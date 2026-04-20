"""
sender.py - Tiến trình Sender (Người gửi)
==========================================
Chức năng:
  1. Đọc bản tin từ bàn phím hoặc biến môi trường MESSAGE
  2. Sinh DES key (8 byte) và IV (8 byte) ngẫu nhiên
  3. Mã hoá bản tin bằng DES-CBC với PKCS#7 padding
  4. Đóng gói: key + IV + length header (4 byte) + ciphertext
  5. Kết nối TCP tới Receiver và gửi toàn bộ packet

Luồng hoạt động:
  Sender --[connect]--> Receiver (đang listen trên port)
  Sender --[sendall]--> gửi packet = key(8) + IV(8) + len(4) + ciphertext(N)

Cách chạy:
  python sender.py
  Hoặc với biến môi trường:
  set MESSAGE=Xin chao FIT4012 & python sender.py

Tham khảo: https://github.com/TrangLe1912/fit4012-lab3-des-socket-starterkit

LƯU Ý: Chỉ sử dụng cho mục đích học tập trên localhost.
"""

import os
import socket
import sys
from des_socket_utils import encrypt_des_cbc, build_packet

# Cấu hình kết nối - mặc định kết nối tới localhost:6000
SERVER_IP = os.getenv('SERVER_IP', '127.0.0.1')
SERVER_PORT = int(os.getenv('SERVER_PORT', '6000'))
MESSAGE_ENV = os.getenv('MESSAGE')
LOG_FILE = os.getenv('SENDER_LOG_FILE', '')


def get_message() -> bytes:
    """
    Lấy bản tin cần gửi.
    Ưu tiên lấy từ biến môi trường MESSAGE (để hỗ trợ tự động hoá test).
    Nếu không có thì yêu cầu nhập từ bàn phím.
    """
    if MESSAGE_ENV is not None:
        return MESSAGE_ENV.encode('utf-8')
    plain = input("Nhập bản tin: ")
    return plain.encode('utf-8')


def main() -> None:
    """
    Hàm chính của Sender:
    1. Lấy bản tin
    2. Mã hoá DES-CBC (tự sinh key + IV)
    3. Đóng gói thành packet
    4. Kết nối TCP và gửi
    5. In log kết quả
    """
    try:
        plain = get_message()
        print(f"[*] Bản tin gốc: {plain.decode('utf-8')}")
        print(f"[*] Độ dài bản tin: {len(plain)} byte")

        # Bước 1: Mã hoá DES-CBC
        key, iv, cipher_bytes = encrypt_des_cbc(plain)
        print(f"[*] Đã mã hoá thành công. Ciphertext: {len(cipher_bytes)} byte")

        # Bước 2: Đóng gói packet
        overall = build_packet(key, iv, cipher_bytes)
        print(f"[*] Packet tổng: {len(overall)} byte (header 20 + ciphertext {len(cipher_bytes)})")

        # Bước 3: Kết nối TCP và gửi
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(10)  # Timeout 10 giây tránh treo vô hạn
            print(f"[*] Đang kết nối tới {SERVER_IP}:{SERVER_PORT}...")
            s.connect((SERVER_IP, SERVER_PORT))
            s.sendall(overall)
            print(f"[+] Đã gửi packet thành công!")

        # Bước 4: In thông tin log
        lines = [
            "[+] Đã gửi bản mã thành công.",
            f"Key (hex)       : {key.hex()}",
            f"IV (hex)        : {iv.hex()}",
            f"Ciphertext (hex): {cipher_bytes.hex()}",
            f"Packet size     : {len(overall)} byte",
        ]
        print("--- Thông tin gửi ---")
        for line in lines:
            print(line)

        # Ghi log nếu có chỉ định file
        if LOG_FILE:
            with open(LOG_FILE, 'w', encoding='utf-8') as f:
                f.write('\n'.join(lines) + '\n')
            print(f"[*] Log đã ghi vào: {LOG_FILE}")

    except ConnectionRefusedError:
        print("[!] Lỗi: Không thể kết nối. Hãy chắc chắn Receiver đang chạy trước.", file=sys.stderr)
        sys.exit(1)
    except socket.timeout:
        print("[!] Lỗi: Kết nối bị timeout.", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[!] Lỗi không mong đợi: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
