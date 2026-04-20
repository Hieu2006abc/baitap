"""
receiver.py - Tiến trình Receiver (Người nhận)
===============================================
Chức năng:
  1. Mở cổng TCP và lắng nghe kết nối (bind + listen + accept)
  2. Nhận header 20 byte: key(8) + IV(8) + length(4)
  3. Nhận ciphertext theo độ dài đã đọc từ header
  4. Giải mã DES-CBC và bỏ PKCS#7 padding
  5. Hiển thị bản rõ gốc

Luồng hoạt động:
  Receiver --[bind]--> 0.0.0.0:6000
  Receiver --[listen]--> chờ kết nối
  Receiver --[accept]--> chấp nhận Sender
  Receiver --[recv]-->  đọc header 20 byte -> parse key, IV, length
  Receiver --[recv]-->  đọc ciphertext (length byte)
  Receiver --[decrypt]--> giải mã DES-CBC -> bản rõ

Cách chạy:
  python receiver.py          (chạy trước sender.py)

Tham khảo: https://github.com/TrangLe1912/fit4012-lab3-des-socket-starterkit

LƯU Ý: Chỉ sử dụng cho mục đích học tập trên localhost.
"""

import os
import socket
import sys
from des_socket_utils import HEADER_SIZE, parse_header, recv_exact, decrypt_des_cbc

# Cấu hình lắng nghe - 0.0.0.0 để chấp nhận mọi interface, port 6000
HOST = os.getenv('RECEIVER_HOST', '0.0.0.0')
PORT = int(os.getenv('RECEIVER_PORT', '6000'))
TIMEOUT = float(os.getenv('SOCKET_TIMEOUT', '30'))
OUTPUT_FILE = os.getenv('RECEIVER_OUTPUT_FILE', '')
LOG_FILE = os.getenv('RECEIVER_LOG_FILE', '')

# Giới hạn kích thước ciphertext để tránh tấn công cấp phát bộ nhớ
MAX_CIPHERTEXT_SIZE = 10 * 1024 * 1024  # 10 MB


def main() -> None:
    """
    Hàm chính của Receiver:
    1. Bind và listen trên cổng TCP
    2. Accept kết nối từ Sender
    3. Nhận header -> parse key, IV, length
    4. Nhận ciphertext
    5. Giải mã và hiển thị kết quả
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            # Cho phép tái sử dụng cổng ngay sau khi đóng
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((HOST, PORT))
            s.listen(1)
            s.settimeout(TIMEOUT)
            print(f"[*] Receiver đang lắng nghe tại {HOST}:{PORT}...")
            print(f"[*] Timeout: {TIMEOUT}s. Đang chờ Sender kết nối...")

            # Bước 1: Chấp nhận kết nối
            conn, addr = s.accept()
            with conn:
                print(f"[+] Kết nối thành công từ {addr[0]}:{addr[1]}")
                conn.settimeout(TIMEOUT)

                # Bước 2: Nhận header 20 byte (key + IV + length)
                print(f"[*] Đang nhận header ({HEADER_SIZE} byte)...")
                header = recv_exact(conn, HEADER_SIZE)
                key, iv, length = parse_header(header)
                print(f"[*] Header nhận được:")
                print(f"    Key (hex) : {key.hex()}")
                print(f"    IV (hex)  : {iv.hex()}")
                print(f"    Length    : {length} byte")

                # Kiểm tra giới hạn kích thước
                if length > MAX_CIPHERTEXT_SIZE:
                    print(f"[!] Lỗi: Kích thước ciphertext ({length} byte) vượt quá giới hạn ({MAX_CIPHERTEXT_SIZE} byte).")
                    sys.exit(1)

                if length == 0:
                    print("[!] Lỗi: Length header = 0, không có ciphertext để giải mã.")
                    sys.exit(1)

                # Bước 3: Nhận ciphertext
                print(f"[*] Đang nhận ciphertext ({length} byte)...")
                cipher_bytes = recv_exact(conn, length)
                print(f"[+] Đã nhận đủ ciphertext: {len(cipher_bytes)} byte")
                print(f"    Ciphertext (hex): {cipher_bytes.hex()}")

                # Bước 4: Giải mã DES-CBC
                print("[*] Đang giải mã DES-CBC...")
                plaintext = decrypt_des_cbc(key, iv, cipher_bytes)
                message = plaintext.decode('utf-8', errors='replace')

                # Bước 5: Hiển thị kết quả
                print("=" * 50)
                line = f"[+] Bản tin gốc: {message}"
                print(line)
                print("=" * 50)

                # Ghi output file nếu cần
                if OUTPUT_FILE:
                    with open(OUTPUT_FILE, 'w', encoding='utf-8') as f:
                        f.write(message)
                    print(f"[*] Bản rõ đã ghi vào: {OUTPUT_FILE}")

                # Ghi log nếu cần
                if LOG_FILE:
                    log_lines = [
                        f"[+] Kết nối từ: {addr[0]}:{addr[1]}",
                        f"Key (hex) : {key.hex()}",
                        f"IV (hex)  : {iv.hex()}",
                        f"Length    : {length}",
                        f"Ciphertext (hex): {cipher_bytes.hex()}",
                        line,
                    ]
                    with open(LOG_FILE, 'w', encoding='utf-8') as f:
                        f.write('\n'.join(log_lines) + '\n')
                    print(f"[*] Log đã ghi vào: {LOG_FILE}")

    except socket.timeout:
        print("[!] Lỗi: Timeout - không có kết nối nào trong thời gian chờ.", file=sys.stderr)
        sys.exit(1)
    except ConnectionError as e:
        print(f"[!] Lỗi kết nối: {e}", file=sys.stderr)
        sys.exit(1)
    except ValueError as e:
        print(f"[!] Lỗi dữ liệu/giải mã: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[!] Lỗi không mong đợi: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
