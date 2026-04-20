import tkinter as tk
import customtkinter as cctk
import socket
import threading
from des_socket_utils import HEADER_SIZE, parse_header, recv_exact, decrypt_des_cbc
import sys
import os

# Set appearance mode and color theme
cctk.set_appearance_mode("dark")
cctk.set_default_color_theme("green")

class ReceiverGUI(cctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("DES-CBC Secure Receiver")
        self.geometry("700x700")

        # Variables
        self.is_listening = False
        self.server_thread = None
        self.server_socket = None

        # Layout configuration
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        # --- Header ---
        self.header_label = cctk.CTkLabel(self, text="DES Socket Receiver", font=cctk.CTkFont(size=24, weight="bold"))
        self.header_label.grid(row=0, column=0, padx=20, pady=(20, 10))

        # --- Control Frame ---
        self.control_frame = cctk.CTkFrame(self)
        self.control_frame.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        self.control_frame.grid_columnconfigure(1, weight=1)

        self.port_label = cctk.CTkLabel(self.control_frame, text="Listen Port:")
        self.port_label.grid(row=0, column=0, padx=(10, 5), pady=10)
        self.port_entry = cctk.CTkEntry(self.control_frame, placeholder_text="6000")
        self.port_entry.insert(0, "6000")
        self.port_entry.grid(row=0, column=1, padx=5, pady=10, sticky="ew")

        self.listen_button = cctk.CTkButton(self.control_frame, text="Start Listening", command=self.toggle_listen, fg_color="#28a745", hover_color="#218838")
        self.listen_button.grid(row=0, column=2, padx=10, pady=10)

        # --- Status Indicator ---
        self.status_label = cctk.CTkLabel(self, text="Status: IDLE", text_color="gray")
        self.status_label.grid(row=2, column=0, padx=20, pady=5, sticky="w")

        # --- Received Content Log ---
        self.log_frame = cctk.CTkFrame(self)
        self.log_frame.grid(row=3, column=0, padx=20, pady=(10, 20), sticky="nsew")
        self.log_frame.grid_columnconfigure(0, weight=1)
        self.log_frame.grid_rowconfigure(1, weight=1)

        self.log_label = cctk.CTkLabel(self.log_frame, text="Received Messages & Logs:", font=cctk.CTkFont(weight="bold"))
        self.log_label.grid(row=0, column=0, padx=10, pady=(10, 0), sticky="w")

        self.log_text = cctk.CTkTextbox(self.log_frame, font=cctk.CTkFont(family="Consolas"))
        self.log_text.grid(row=1, column=0, padx=10, pady=10, sticky="nsew")
        self.log_text.configure(state="disabled")

    def log(self, message, level="INFO"):
        self.log_text.configure(state="normal")
        color_tag = "standard"
        if level == "ERROR":
            self.log_text.insert("end", f"[{level}] {message}\n")
        elif level == "CRYPTO":
            self.log_text.insert("end", f"[{level}] {message}\n")
        elif level == "MSG":
            self.log_text.insert("end", f"--- RECEIVED DATA ---\n{message}\n---------------------\n")
        else:
            self.log_text.insert("end", f"[{level}] {message}\n")
        
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def toggle_listen(self):
        if not self.is_listening:
            try:
                port = int(self.port_entry.get().strip())
                self.start_server(port)
            except ValueError:
                self.log("Error: Invalid port!", "ERROR")
        else:
            self.stop_server()

    def start_server(self, port):
        self.is_listening = True
        self.listen_button.configure(text="Stop Listening", fg_color="#dc3545", hover_color="#c82333")
        self.status_label.configure(text=f"Status: LISTENING on port {port}", text_color="#28a745")
        self.log(f"Server started on port {port}. Waiting for connections...")
        
        self.server_thread = threading.Thread(target=self.server_loop, args=(port,), daemon=True)
        self.server_thread.start()

    def stop_server(self):
        self.is_listening = False
        if self.server_socket:
            try:
                # Force close by connecting to itself or just closing
                self.server_socket.close()
            except:
                pass
        self.listen_button.configure(text="Start Listening", fg_color="#28a745", hover_color="#218838")
        self.status_label.configure(text="Status: IDLE", text_color="gray")
        self.log("Server stopped.")

    def server_loop(self, port):
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind(("0.0.0.0", port))
            self.server_socket.listen(5)
            
            while self.is_listening:
                try:
                    self.server_socket.settimeout(1.0)
                    try:
                        conn, addr = self.server_socket.accept()
                    except socket.timeout:
                        continue
                        
                    self.log(f"Connected by {addr}")
                    with conn:
                        # Receive header
                        header = recv_exact(conn, HEADER_SIZE)
                        key, iv, length = parse_header(header)
                        self.log(f"Header received: Len={length}", "CRYPTO")
                        self.log(f"Key (hex): {key.hex()}", "CRYPTO")
                        self.log(f"IV (hex):  {iv.hex()}", "CRYPTO")
                        
                        # Receive ciphertext
                        cipher_bytes = recv_exact(conn, length)
                        self.log(f"Ciphertext received ({len(cipher_bytes)} bytes)", "CRYPTO")
                        
                        # Decrypt
                        plain_bytes = decrypt_des_cbc(key, iv, cipher_bytes)
                        message = plain_bytes.decode('utf-8', errors='replace')
                        
                        self.log(message, "MSG")
                        
                except Exception as e:
                    if self.is_listening:
                        self.log(f"Session Error: {str(e)}", "ERROR")
        except Exception as e:
            if self.is_listening:
                self.log(f"Server Error: {str(e)}", "ERROR")
        finally:
            self.after(0, self.stop_server)

if __name__ == "__main__":
    app = ReceiverGUI()
    app.mainloop()
