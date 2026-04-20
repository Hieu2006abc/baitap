"""
des_socket_utils.py - Module tiện ích cho hệ thống DES qua Socket
===================================================================
Cung cấp các hàm:
  - pad / unpad      : PKCS#7 padding cho DES block size = 8
  - encrypt_des_cbc  : mã hoá DES-CBC
  - decrypt_des_cbc  : giải mã DES-CBC
  - build_packet     : đóng gói key + IV + length header + ciphertext
  - parse_header     : tách header 20 byte thành key, IV, length
  - recv_exact       : nhận chính xác n byte từ socket

Tham khảo mã nguồn gốc từ:
  https://github.com/TrangLe1912/fit4012-lab3-des-socket-starterkit

LƯU Ý: Hệ thống này chỉ dùng cho mục đích học tập.
       Không sử dụng trong môi trường sản xuất thực tế.
"""

import os
import struct
from typing import Tuple
from Crypto.Cipher import DES

# DES block size = 8 byte
BLOCK_SIZE = 8
# Header = 8 byte key + 8 byte IV + 4 byte length
HEADER_SIZE = 8 + 8 + 4


def pad(data: bytes) -> bytes:
    """
    Thêm padding PKCS#7 cho dữ liệu.
    Đảm bảo dữ liệu có độ dài là bội số của BLOCK_SIZE (8 byte).
    
    Ví dụ: nếu data = b'Hello' (5 byte), cần thêm 3 byte padding -> b'Hello\\x03\\x03\\x03'
    Nếu data đã đúng bội số 8, thêm 8 byte padding (\\x08 * 8).
    """
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len]) * pad_len


def unpad(data: bytes) -> bytes:
    """
    Bỏ padding PKCS#7.
    Kiểm tra giá trị padding byte cuối và xoá phần padding.
    
    Raises:
        ValueError: nếu dữ liệu rỗng hoặc padding không hợp lệ.
    """
    if not data:
        raise ValueError("Dữ liệu rỗng, không thể bỏ padding.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise ValueError(f"Padding không hợp lệ: giá trị padding = {pad_len}, phải nằm trong [1, {BLOCK_SIZE}].")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Padding PKCS#7 không hợp lệ: các byte padding không nhất quán.")
    return data[:-pad_len]


def encrypt_des_cbc(plain: bytes, key: bytes | None = None, iv: bytes | None = None) -> Tuple[bytes, bytes, bytes]:
    """
    Mã hoá DES-CBC với PKCS#7 padding.
    
    Args:
        plain: bản rõ cần mã hoá
        key: khoá DES 8 byte (nếu None thì sinh ngẫu nhiên)
        iv: vector khởi tạo 8 byte (nếu None thì sinh ngẫu nhiên)
    
    Returns:
        Tuple (key, iv, ciphertext)
    
    Raises:
        ValueError: nếu key hoặc IV không đúng 8 byte
    """
    key = key or os.urandom(8)
    iv = iv or os.urandom(8)
    if len(key) != 8 or len(iv) != 8:
        raise ValueError("DES key và IV phải dài đúng 8 byte.")
    des = DES.new(key, DES.MODE_CBC, iv)
    cipher_bytes = des.encrypt(pad(plain))
    return key, iv, cipher_bytes


def decrypt_des_cbc(key: bytes, iv: bytes, cipher_bytes: bytes) -> bytes:
    """
    Giải mã DES-CBC và bỏ PKCS#7 padding.
    
    Args:
        key: khoá DES 8 byte
        iv: vector khởi tạo 8 byte
        cipher_bytes: bản mã cần giải
    
    Returns:
        Bản rõ sau khi giải mã và bỏ padding
    
    Raises:
        ValueError: nếu key/IV sai kích thước hoặc ciphertext không hợp lệ
    """
    if len(key) != 8 or len(iv) != 8:
        raise ValueError("DES key và IV phải dài đúng 8 byte.")
    if len(cipher_bytes) == 0:
        raise ValueError("Ciphertext rỗng, không thể giải mã.")
    if len(cipher_bytes) % BLOCK_SIZE != 0:
        raise ValueError(f"Ciphertext phải có độ dài là bội số của {BLOCK_SIZE} byte, nhận được {len(cipher_bytes)} byte.")
    des = DES.new(key, DES.MODE_CBC, iv)
    return unpad(des.decrypt(cipher_bytes))


def build_packet(key: bytes, iv: bytes, cipher_bytes: bytes) -> bytes:
    """
    Đóng gói dữ liệu thành packet gửi qua socket.
    
    Cấu trúc packet:
      [key 8 byte] [IV 8 byte] [length 4 byte big-endian] [ciphertext N byte]
    
    Tổng header = 20 byte, theo sau là ciphertext.
    """
    return key + iv + struct.pack('!I', len(cipher_bytes)) + cipher_bytes


def parse_header(header: bytes) -> tuple[bytes, bytes, int]:
    """
    Phân tích header 20 byte thành key, IV, và độ dài ciphertext.
    
    Args:
        header: 20 byte nhận từ socket
    
    Returns:
        Tuple (key, iv, ciphertext_length)
    
    Raises:
        ValueError: nếu header không đúng 20 byte
    """
    if len(header) != HEADER_SIZE:
        raise ValueError(f"Header phải dài đúng {HEADER_SIZE} byte (8 key + 8 IV + 4 length), nhận được {len(header)} byte.")
    key = header[:8]
    iv = header[8:16]
    length = struct.unpack('!I', header[16:20])[0]
    return key, iv, length


def recv_exact(conn, n: int) -> bytes:
    """
    Nhận chính xác n byte từ socket connection.
    
    TCP là stream-based nên một lần recv() có thể nhận ít hơn n byte.
    Hàm này lặp cho đến khi nhận đủ hoặc raise lỗi nếu kết nối bị đóng.
    
    Raises:
        ConnectionError: nếu kết nối bị đóng trước khi nhận đủ dữ liệu
    """
    chunks = []
    received = 0
    while received < n:
        chunk = conn.recv(n - received)
        if not chunk:
            raise ConnectionError(f"Kết nối bị đóng trước khi nhận đủ dữ liệu (đã nhận {received}/{n} byte).")
        chunks.append(chunk)
        received += len(chunk)
    return b''.join(chunks)
