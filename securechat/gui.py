import sys
import os
import json
import base64
import threading
import time
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QTextEdit, QLineEdit, QPushButton, 
                             QListWidget, QLabel, QInputDialog, QMessageBox, 
                             QDialog, QFormLayout, QTabWidget, QSplitter,
                             QListWidgetItem, QMenu)
from PyQt6.QtCore import Qt, pyqtSignal, QObject, pyqtSlot
from PyQt6.QtGui import QFont, QColor, QAction

from securechat.client import SecureChatClient
from securechat.crypto import (generate_keypair, serialize_public_key, 
                              deserialize_public_key, encrypt_private_key, 
                              decrypt_private_key, derive_group_key, 
                              decrypt_symmetric, decrypt_message, 
                              verify_signature, get_certificate_fingerprint)
import ssl
import socket

class GUIClient(SecureChatClient, QObject):
    # Signals must be defined at class level
    message_received = pyqtSignal(str, str, str, str) # from, to, message, type (dm/group)
    user_list_updated = pyqtSignal(list)
    group_list_updated = pyqtSignal(list)
    group_update = pyqtSignal(str, str, str) # action, name, user
    connection_error = pyqtSignal(str)
    connected_signal = pyqtSignal()
    
    def __init__(self, host, port, username, password, trust_callback=None):
        QObject.__init__(self)
        self.gui_password = password
        self.trust_callback = trust_callback
        # We initialize the parent, which calls load_or_generate_keys
        # We need to make sure load_or_generate_keys uses our gui_password
        super().__init__(host, port, username)

    def load_or_generate_keys(self):
        # Override to use self.gui_password instead of getpass
        key_file = f"{self.username}_keys.json"
        if os.path.exists(key_file):
            try:
                with open(key_file, 'r') as f:
                    data = json.load(f)
                self.private_key = decrypt_private_key(data['private'], self.gui_password)
                self.public_key = deserialize_public_key(data['public'])
            except Exception as e:
                # If loading fails, we might want to regenerate or fail
                # For now, let's try to regenerate if it fails (backup old one)
                if os.path.exists(key_file):
                    os.rename(key_file, f"{key_file}.backup_{int(time.time())}")
                self._generate_new_keys()
        else:
            self._generate_new_keys()
        
        self.load_group_keys()

    def _generate_new_keys(self):
        # Override to use self.gui_password
        self.private_key, self.public_key = generate_keypair()
        data = {
            'private': encrypt_private_key(self.private_key, self.gui_password),
            'public': serialize_public_key(self.public_key)
        }
        key_file = f"{self.username}_keys.json"
        with open(key_file, 'w') as f:
            json.dump(data, f)

    def connect(self):
        # Override to handle certificate trust via callback
        trusted_certs_file = "trusted_certs.json"
        trusted_certs = {}
        if os.path.exists(trusted_certs_file):
            try:
                with open(trusted_certs_file, 'r') as f:
                    trusted_certs = json.load(f)
            except:
                pass

        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        try:
            # Check certificate
            temp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            temp_sock = context.wrap_socket(temp_sock)
            temp_sock.connect((self.server_host, self.server_port))
            der_cert = temp_sock.getpeercert(binary_form=True)
            temp_sock.close()
            
            if der_cert:
                pem_cert = ssl.DER_cert_to_PEM_cert(der_cert)
                fingerprint = get_certificate_fingerprint(pem_cert)
                server_id = f"{self.server_host}:{self.server_port}"
                
                if server_id in trusted_certs:
                    if trusted_certs[server_id] != fingerprint:
                        if self.trust_callback:
                            if not self.trust_callback(server_id, fingerprint, "CHANGED"):
                                raise Exception("Certificate fingerprint mismatch rejected by user")
                        else:
                             raise Exception("Certificate fingerprint mismatch")
                else:
                    if self.trust_callback:
                        if self.trust_callback(server_id, fingerprint, "NEW"):
                            trusted_certs[server_id] = fingerprint
                            with open(trusted_certs_file, 'w') as f:
                                json.dump(trusted_certs, f)
                        else:
                            raise Exception("Certificate rejected by user")
                    else:
                        # Auto-trust if no callback (not ideal but keeps it simple if callback missing)
                        pass
            
            # Real connection
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket = context.wrap_socket(self.socket)
            self.socket.connect((self.server_host, self.server_port))
            
            msg = {
                'username': self.username,
                'pub_key': serialize_public_key(self.public_key)
            }
            self.socket.send(json.dumps(msg).encode())
            
            # Start listening thread
            threading.Thread(target=self.listen, daemon=True).start()
            
            # Wait for connection confirmation (handled in listen)
            
        except Exception as e:
            self.connection_error.emit(str(e))

    def listen(self):
        # Override to emit signals
        while True:
            try:
                data = self.socket.recv(4096)
                if not data:
                    self.connection_error.emit("Connection closed by server")
                    break
                msg = json.loads(data.decode())
                
                if msg['type'] == 'users':
                    for u, pk in msg['users'].items():
                        self.users[u] = deserialize_public_key(pk)
                    self.connected = True
                    self.connected_signal.emit()
                    self.user_list_updated.emit(list(self.users.keys()))
                    
                elif msg['type'] == 'new_user':
                    self.users[msg['username']] = deserialize_public_key(msg['pub_key'])
                    self.user_list_updated.emit(list(self.users.keys()))
                    
                elif msg['type'] == 'pending_messages':
                    for pending_msg in msg['messages']:
                        self.handle_message(pending_msg)
                        
                elif msg['type'] == 'federated_users':
                    for u, pk in msg['users'].items():
                        self.users[u] = deserialize_public_key(pk)
                    self.user_list_updated.emit(list(self.users.keys()))
                    
                elif msg['type'] == 'group_update':
                    self.group_update.emit(msg['action'], msg['name'], msg.get('user', ''))
                    
                elif msg['type'] == 'groups':
                    self.group_list_updated.emit(msg['groups'])
                    
                elif msg['type'] == 'message':
                    self.handle_message(msg)
                    
                elif msg['type'] == 'error':
                    self.connection_error.emit(msg['message'])
                    
            except Exception as e:
                self.connection_error.emit(f"Error: {e}")
                break

    def handle_message(self, msg):
        # Override to emit signal instead of print
        from_user = msg['from']
        to = msg.get('to', '')
        encrypted = base64.b64decode(msg['encrypted'])
        signature = base64.b64decode(msg['signature'])
        
        message_text = ""
        msg_type = "dm"
        
        if to.startswith('group:'):
            msg_type = "group"
            group_name = to[6:]
            if group_name in self.group_keys:
                group_password = self.group_keys[group_name]
                group_key = derive_group_key(group_name, group_password)
                try:
                    message_text = decrypt_symmetric(group_key, encrypted)
                except:
                    message_text = "[Decryption Failed: Wrong Password]"
            else:
                message_text = "[Decryption Failed: No Password for Group]"
        else:
            try:
                message_text = decrypt_message(self.private_key, encrypted)
            except:
                message_text = "[Decryption Failed]"

        # Verify signature
        if from_user in self.users:
            if verify_signature(self.users[from_user], message_text, signature):
                self.message_received.emit(from_user, to, message_text, msg_type)
            else:
                self.message_received.emit(from_user, to, "[Invalid Signature]", msg_type)
        else:
            self.message_received.emit(from_user, to, "[Unknown User]", msg_type)

class LoginDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("SecureChat Login")
        self.setModal(True)
        
        layout = QFormLayout(self)
        
        self.host_input = QLineEdit("localhost")
        self.port_input = QLineEdit("12346")
        self.username_input = QLineEdit()
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        
        layout.addRow("Server Host:", self.host_input)
        layout.addRow("Server Port:", self.port_input)
        layout.addRow("Username:", self.username_input)
        layout.addRow("Password:", self.password_input)
        
        self.login_btn = QPushButton("Login")
        self.login_btn.clicked.connect(self.accept)
        layout.addRow(self.login_btn)

    def get_data(self):
        return (self.host_input.text(), 
                int(self.port_input.text()), 
                self.username_input.text(), 
                self.password_input.text())

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("SecureChat")
        self.resize(800, 600)
        self.client = None
        self.current_chat = None # username or group:name
        self.chat_history = {} # target -> text
        
        self.init_ui()
        self.show_login()

    def init_ui(self):
        # Main layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QHBoxLayout(central_widget)
        
        # Left sidebar (Users & Groups)
        sidebar_layout = QVBoxLayout()
        
        self.tabs = QTabWidget()
        
        # Users list
        self.user_list = QListWidget()
        self.user_list.itemClicked.connect(self.on_user_selected)
        self.tabs.addTab(self.user_list, "Users")
        
        # Groups list
        self.group_list = QListWidget()
        self.group_list.itemClicked.connect(self.on_group_selected)
        self.group_list.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.group_list.customContextMenuRequested.connect(self.show_group_context_menu)
        self.tabs.addTab(self.group_list, "Groups")
        
        sidebar_layout.addWidget(self.tabs)
        
        # Group buttons
        group_btn_layout = QHBoxLayout()
        self.create_group_btn = QPushButton("Create Group")
        self.create_group_btn.clicked.connect(self.create_group_dialog)
        self.join_group_btn = QPushButton("Join Group")
        self.join_group_btn.clicked.connect(self.join_group_dialog)
        group_btn_layout.addWidget(self.create_group_btn)
        group_btn_layout.addWidget(self.join_group_btn)
        sidebar_layout.addLayout(group_btn_layout)
        
        # Federation button
        self.federate_btn = QPushButton("Federate Server")
        self.federate_btn.clicked.connect(self.federate_dialog)
        sidebar_layout.addWidget(self.federate_btn)
        
        # Right chat area
        chat_layout = QVBoxLayout()
        
        self.chat_label = QLabel("Select a user or group to chat")
        self.chat_label.setFont(QFont("Arial", 12, QFont.Weight.Bold))
        chat_layout.addWidget(self.chat_label)
        
        self.chat_display = QTextEdit()
        self.chat_display.setReadOnly(True)
        chat_layout.addWidget(self.chat_display)
        
        input_layout = QHBoxLayout()
        self.msg_input = QLineEdit()
        self.msg_input.returnPressed.connect(self.send_message)
        self.send_btn = QPushButton("Send")
        self.send_btn.clicked.connect(self.send_message)
        
        input_layout.addWidget(self.msg_input)
        input_layout.addWidget(self.send_btn)
        chat_layout.addLayout(input_layout)
        
        # Splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)
        sidebar_widget = QWidget()
        sidebar_widget.setLayout(sidebar_layout)
        chat_widget = QWidget()
        chat_widget.setLayout(chat_layout)
        
        splitter.addWidget(sidebar_widget)
        splitter.addWidget(chat_widget)
        splitter.setSizes([200, 600])
        
        main_layout.addWidget(splitter)

    def show_login(self):
        dialog = LoginDialog(self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            host, port, username, password = dialog.get_data()
            self.start_client(host, port, username, password)
        else:
            sys.exit()

    def start_client(self, host, port, username, password):
        self.client = GUIClient(host, port, username, password, self.trust_callback)
        
        # Connect signals
        self.client.message_received.connect(self.on_message_received)
        self.client.user_list_updated.connect(self.update_user_list)
        self.client.group_list_updated.connect(self.update_group_list)
        self.client.group_update.connect(self.on_group_update)
        self.client.connection_error.connect(self.on_error)
        self.client.connected_signal.connect(self.on_connected)
        
        # Start connection in background (connect is blocking but we want to catch errors)
        # For simplicity in this example, we call it directly, but in prod use QThread
        try:
            self.client.connect()
            # Request group list
            self.client.send_group_action('list', '')
        except Exception as e:
            QMessageBox.critical(self, "Connection Error", str(e))
            self.show_login()

    def trust_callback(self, server_id, fingerprint, status):
        msg = f"Server: {server_id}\nFingerprint: {fingerprint}\n\n"
        if status == "CHANGED":
            msg += "WARNING: Fingerprint has CHANGED! This could be an attack."
            icon = QMessageBox.Icon.Critical
        else:
            msg += "First time connecting. Do you trust this server?"
            icon = QMessageBox.Icon.Question
            
        reply = QMessageBox.question(self, "Certificate Trust", msg, 
                                   QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, 
                                   QMessageBox.StandardButton.No)
        return reply == QMessageBox.StandardButton.Yes

    def on_connected(self):
        self.setWindowTitle(f"SecureChat - {self.client.username}")

    def update_user_list(self, users):
        self.user_list.clear()
        for user in users:
            if user != self.client.username:
                self.user_list.addItem(user)

    def update_group_list(self, groups):
        self.group_list.clear()
        for group in groups:
            item = QListWidgetItem(group)
            # Check if we have key
            if group in self.client.group_keys:
                item.setForeground(QColor("green"))
            else:
                item.setForeground(QColor("red"))
            self.group_list.addItem(item)

    def on_user_selected(self, item):
        username = item.text()
        self.switch_chat(username)

    def on_group_selected(self, item):
        group_name = item.text()
        self.switch_chat(f"group:{group_name}")

    def switch_chat(self, target):
        self.current_chat = target
        self.chat_label.setText(f"Chatting with: {target}")
        self.chat_display.clear()
        if target in self.chat_history:
            self.chat_display.setText(self.chat_history[target])

    def send_message(self):
        if not self.current_chat or not self.msg_input.text():
            return
            
        msg = self.msg_input.text()
        self.client.send_message(self.current_chat, msg)
        
        # Display own message
        self.append_message(self.current_chat, f"Me: {msg}")
        self.msg_input.clear()

    def on_message_received(self, from_user, to, message, msg_type):
        if msg_type == "group":
            target = to # group:name
            display_msg = f"{from_user}: {message}"
        else:
            target = from_user
            display_msg = f"{from_user}: {message}"
            
        self.append_message(target, display_msg)

    def append_message(self, target, message):
        if target not in self.chat_history:
            self.chat_history[target] = ""
        self.chat_history[target] += message + "\n"
        
        if self.current_chat == target:
            self.chat_display.append(message)

    def create_group_dialog(self):
        name, ok = QInputDialog.getText(self, "Create Group", "Group Name:")
        if ok and name:
            password, ok = QInputDialog.getText(self, "Group Password", "Password:", QLineEdit.EchoMode.Password)
            if ok and password:
                self.client.group_keys[name] = password
                self.client.save_group_keys()
                self.client.send_group_action('create', name)

    def join_group_dialog(self):
        name, ok = QInputDialog.getText(self, "Join Group", "Group Name:")
        if ok and name:
            password, ok = QInputDialog.getText(self, "Group Password", "Password:", QLineEdit.EchoMode.Password)
            if ok and password:
                self.client.group_keys[name] = password
                self.client.save_group_keys()
                self.client.send_group_action('join', name)

    def federate_dialog(self):
        text, ok = QInputDialog.getText(self, "Federate", "Server (host:port):")
        if ok and text:
            try:
                host, port = text.split(':')
                self.client.send_federation_request(host, int(port))
            except:
                QMessageBox.warning(self, "Error", "Invalid format. Use host:port")

    def on_group_update(self, action, name, user):
        if action == 'created':
            self.client.send_group_action('list', '') # Refresh list
        elif action == 'joined' and user == self.client.username:
            self.client.send_group_action('list', '')

    def on_error(self, msg):
        QMessageBox.warning(self, "Error", msg)
        
    def show_group_context_menu(self, pos):
        item = self.group_list.itemAt(pos)
        if item:
            menu = QMenu()
            leave_action = QAction("Leave Group", self)
            leave_action.triggered.connect(lambda: self.leave_group(item.text()))
            menu.addAction(leave_action)
            menu.exec(self.group_list.mapToGlobal(pos))
            
    def leave_group(self, name):
        self.client.send_group_action('leave', name)
        self.client.send_group_action('list', '')

def main():
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())

if __name__ == '__main__':
    main()
