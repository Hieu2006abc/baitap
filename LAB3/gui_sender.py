import tkinter as tk
import customtkinter as cctk
import socket
import threading
from des_socket_utils import encrypt_des_cbc, build_packet
import sys
import os

# Set appearance mode and color theme
cctk.set_appearance_mode("dark")
cctk.set_default_color_theme("blue")

class SenderGUI(cctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("DES-CBC Secure Sender")
        self.geometry("700x600")

        # Layout configuration
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(4, weight=1)

        # --- Header ---
        self.header_label = cctk.CTkLabel(self, text="DES Socket Sender", font=cctk.CTkFont(size=24, weight="bold"))
        self.header_label.grid(row=0, column=0, padx=20, pady=(20, 10))

        # --- Connection Settings Frame ---
        self.settings_frame = cctk.CTkFrame(self)
        self.settings_frame.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        self.settings_frame.grid_columnconfigure((1, 3), weight=1)

        self.ip_label = cctk.CTkLabel(self.settings_frame, text="Server IP:")
        self.ip_label.grid(row=0, column=0, padx=(10, 5), pady=10)
        self.ip_entry = cctk.CTkEntry(self.settings_frame, placeholder_text="127.0.0.1")
        self.ip_entry.insert(0, "127.0.0.1")
        self.ip_entry.grid(row=0, column=1, padx=5, pady=10, sticky="ew")

        self.port_label = cctk.CTkLabel(self.settings_frame, text="Port:")
        self.port_label.grid(row=0, column=2, padx=(10, 5), pady=10)
        self.port_entry = cctk.CTkEntry(self.settings_frame, placeholder_text="6000")
        self.port_entry.insert(0, "6000")
        self.port_entry.grid(row=0, column=3, padx=5, pady=10, sticky="ew")

        # --- Message Input ---
        self.message_frame = cctk.CTkFrame(self)
        self.message_frame.grid(row=2, column=0, padx=20, pady=10, sticky="ew")
        self.message_frame.grid_columnconfigure(0, weight=1)

        self.msg_label = cctk.CTkLabel(self.message_frame, text="Message to Encrypt & Send:", font=cctk.CTkFont(weight="bold"))
        self.msg_label.grid(row=0, column=0, padx=10, pady=(10, 0), sticky="w")
        
        self.msg_entry = cctk.CTkTextbox(self.message_frame, height=100)
        self.msg_entry.grid(row=1, column=0, padx=10, pady=10, sticky="ew")
        self.msg_entry.insert("0.0", "Xin chào FIT4012 - DES Socket Lab")

        # --- Actions ---
        self.send_button = cctk.CTkButton(self, text="Encrypt and Send", command=self.handle_send, font=cctk.CTkFont(weight="bold"))
        self.send_button.grid(row=3, column=0, padx=20, pady=10, sticky="ew")

        # --- Log / Console ---
        self.log_frame = cctk.CTkFrame(self)
        self.log_frame.grid(row=4, column=0, padx=20, pady=(10, 20), sticky="nsew")
        self.log_frame.grid_columnconfigure(0, weight=1)
        self.log_frame.grid_rowconfigure(1, weight=1)

        self.log_label = cctk.CTkLabel(self.log_frame, text="Operation Log:", font=cctk.CTkFont(weight="bold"))
        self.log_label.grid(row=0, column=0, padx=10, pady=(10, 0), sticky="w")

        self.log_text = cctk.CTkTextbox(self.log_frame, font=cctk.CTkFont(family="Consolas"))
        self.log_text.grid(row=1, column=0, padx=10, pady=10, sticky="nsew")
        self.log_text.configure(state="disabled")

    def log(self, message, level="INFO"):
        self.log_text.configure(state="normal")
        prefix = f"[{level}] "
        self.log_text.insert("end", prefix + message + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def handle_send(self):
        msg = self.msg_entry.get("0.0", "end").strip()
        if not msg:
            self.log("Error: Message is empty!", "ERROR")
            return

        ip = self.ip_entry.get().strip()
        try:
            port = int(self.port_entry.get().strip())
        except ValueError:
            self.log("Error: Invalid port number!", "ERROR")
            return

        self.send_button.configure(state="disabled", text="Sending...")
        threading.Thread(target=self.send_data, args=(ip, port, msg), daemon=True).start()

    def send_data(self, ip, port, msg):
        try:
            plain_bytes = msg.encode('utf-8')
            self.log(f"Plaintext: {msg}")
            
            # Encrypt
            key, iv, ciphertext = encrypt_des_cbc(plain_bytes)
            self.log(f"Key (hex): {key.hex()}", "CRYPT")
            self.log(f"IV (hex):  {iv.hex()}", "CRYPT")
            self.log(f"Cipher:    {ciphertext.hex()}", "CRYPT")

            # Build packet
            packet = build_packet(key, iv, ciphertext)
            self.log(f"Packet built ({len(packet)} bytes). Connecting...")

            # Send via Socket
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect((ip, port))
                s.sendall(packet)
            
            self.log("SUCCESS: Data sent successfully!", "STATUS")
            
        except ConnectionRefusedError:
            self.log("ERROR: Connection refused. Is the Receiver running?", "ERROR")
        except socket.timeout:
            self.log("ERROR: Connection timed out.", "ERROR")
        except Exception as e:
            self.log(f"ERROR: {str(e)}", "ERROR")
        finally:
            self.after(0, lambda: self.send_button.configure(state="normal", text="Encrypt and Send"))

if __name__ == "__main__":
    app = SenderGUI()
    app.mainloop()
