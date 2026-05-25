# -*- coding: utf-8 -*-
"""
Created on May 2026
Project: AES & Encoding/Hashing Security System
"""

import re
import base64
import os 
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

# =====================================================================
# MODULE 1: PASSWORD COMPLEXITY CHECKER (密碼強度檢查模組)
# =====================================================================

def cypherchecker(password):
    """
    Check password strength based on standard security guidelines.
    檢查使用者輸入的密碼強度是否符合規範（必須同時包含大小寫字母、數字且長度達8碼）。
    
    Args:
        password (str): 使用者輸入的待測密碼字串。
    Returns:
        bool: 四項指標皆通過返回 True，否則返回 False。
    """
    score = 0
    
    # 1. Check for Uppercase Letters (利用正則表達式檢查是否包含大寫字母)
    if re.search(r"[A-Z]", password):
        print("cypher is meets the uppercase letter requirements!")
        score += 1
    else:     
        print("Password doesn't meet the requirements(contains uppercase letter!")
        
    # 2. Check for Lowercase Letters (檢查是否包含小寫字母)
    if re.search(r"[a-z]", password):
        print("cypher meets the minimum letter requirements!")
        score += 1
    else:
        print("Password doesn't meet the requirements(contains lowercase letter)!")
        
    # 3. Check for Minimum Length (檢查密碼長度是否大於或等於 8 位元)
    if len(password) >= 8:
        print("Password length meets the requirement (at least 8 characters!).")
        score += 1
    else:
        print("Password length must meet the requirement(at least 8 charcters!)")
        
    # 4. Check for Numbers (檢查是否包含 0-9 的阿拉伯數字)
    if re.search(r"[0-9]", password):
        print("Password meet the requirement(have number)")
        score += 1
    else:
        print("Password dosen't meet the requirement(don't have number)")
        
    # Final Evaluation (總分判定：四項指標必須全部拿分才算強度合格)
    if score < 4:
        print("Password isn't strong enough!")
        return False
    else:
        print("Password is very storng!")
        return True


# =====================================================================
# MODULE 2: AES STRING ENCRYPTION & DECRYPTION (字串安全加解密模組)
# =====================================================================

def cypher_encoder(key_mode, text_to_encrypt, user_key_str=None):
    """
    Encrypt a plain text string into AES-256-CBC Hex format.
    將明文字串加密為高安全性的 AES-256-CBC 十六進位密文。
    
    Args:
        key_mode (int): 1 為使用者自訂文字密碼（透過 SHA-256 導出固定金鑰），2 為系統隨機生成
        text_to_encrypt (str): 待加密的明文字串
        user_key_str (str): 使用者自訂的文字密碼（僅在模式 1 使用）
    """
    # Key & IV Derivation Process (金鑰與初始化向量生成分支)
    if key_mode == 1:
        # Mode 1: Deterministic key derived from text via SHA-256 (雜湊使用者文字，確保生成固定的 32 位元組 AES Key)
        key_bytes = hashlib.sha256(user_key_str.encode('utf-8')).digest()
        iv_bytes = key_bytes[:16] # Use the first 16 bytes as a deterministic IV (取金鑰前 16 位元組作隨附 IV)
    else:
        # Mode 2: Cryptographically secure random Key and IV (使用密碼學安全隨機數生成全新的安全 Key 與 IV)
        key_bytes = os.urandom(32) # AES-256 需要 32 位元組金鑰
        iv_bytes = os.urandom(16)  # CBC 模式需要 16 位元組的初始化向量
        
    password_bytes = text_to_encrypt.encode('utf-8')
    
    # PKCS7 Padding: AES requires inputs to be multiples of 128-bit blocks (對齊 128-bit 區塊大小的填充處理)
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(password_bytes) + padder.finalize()
    
    # Initialize AES-256-CBC Cipher Engine (初始化 PyCa/Cryptography 的 AES 密碼引擎)
    cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes))
    encryptor = cipher.encryptor()
    
    # Execute encryption and return results as Hex strings (執行加密並將結果轉化為易讀易複製的十六進位字串)
    raw_cipher = encryptor.update(padded_data) + encryptor.finalize()
    return raw_cipher.hex(), key_bytes.hex(), iv_bytes.hex()
 
    
def cypher_decoder(key_mode, cipher_text_hex, hex_key_or_text_key, hex_iv=None):
    """
    Decrypt AES Hex string back to UTF-8 plain text with input error handling.
    將 AES 十六進位密文還原回原始字串，包含完善的格式例外狀況捕捉防禦。
    """
    # Exception Handling 1: Verify Hex format validity (防呆：確保傳入的密文是合法的十六進位字串，避免傳入中文直接崩潰)
    try:
        raw_cipher_text = bytes.fromhex(cipher_text_hex)
    except ValueError:
        raise ValueError("Cipher text is not a valid Hex string! (密文非合法十六進位格式)")

    # Key Parse Branching (根據不同的模式解析對應的金鑰結構)
    if key_mode == 1:
        key_bytes = hashlib.sha256(hex_key_or_text_key.encode('utf-8')).digest()
        if hex_iv is None or hex_iv == "":
            iv_bytes = key_bytes[:16]
        else:
            try:
                iv_bytes = bytes.fromhex(hex_iv)
            except ValueError:
                raise ValueError("IV is not a valid Hex string! (IV非合法十六進位格式)")
    else:
        try:
            key_bytes = bytes.fromhex(hex_key_or_text_key)
            iv_bytes = bytes.fromhex(hex_iv)
        except ValueError:
            raise ValueError("Key or IV is not a valid Hex string! (金鑰或IV格式錯誤)")
        
    # Core AES Decryption Core (核心 AES 解密程序)
    cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes))
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(raw_cipher_text) + decryptor.finalize()
    
    # PKCS7 Unpadding: Remove block padding (解密後移除區塊填充。注意：如果密碼打錯，這一步會噴出 Padding 異常)
    unpadder = padding.PKCS7(128).unpadder()
    password_bytes = unpadder.update(padded_data) + unpadder.finalize()
   
    return password_bytes.decode('utf-8')


# =====================================================================
# MODULE 3: BASE64 & HASH UTILITIES (編碼與雜湊實用工具模組)
# =====================================================================

def base64_encoder(text):
    """將純文字轉換為 Base64 編碼字串，常用於非編碼型資料傳輸"""
    text_bytes = text.encode('utf-8')
    b64_bytes = base64.b64encode(text_bytes)
    return b64_bytes.decode('utf-8')
    

def Base64_decoder(cipher_text):
    """將 Base64 編碼字串反向解碼還原為原生的 UTF-8 純文字"""
    cipher_bytes = cipher_text.encode('utf-8')
    decode_bytes = base64.b64decode(cipher_bytes)
    return decode_bytes.decode('utf-8')


def hash_tool(text, algorithm):
    """
    Standard Hash Utility supporting SHA-256 and MD5.
    標準單向雜湊特徵碼工具（計算出檔案或字串唯一的指紋，具備不可逆性）
    """
    text_bytes = text.encode('utf-8')
    if algorithm == 1:
        hasher = hashlib.sha256(text_bytes) # 現代進階資安保護的雜湊演算法
    elif algorithm == 2:
        hasher = hashlib.md5(text_bytes)    # 傳統雜湊，適合快速檔案校驗（不建議用於密碼存儲）
    else:
        return "Unknown Algorithm"
    return hasher.hexdigest()


# =====================================================================
# MODULE 4: FILE ENCRYPTION SYSTEM (進階檔案安全加密系統)
# =====================================================================

def file_encoder(file_path, user_key_str, file_mode):
    """
    Encrypt files using AES-256-CBC. Features OOM-prevention via chunk streaming.
    檔案加密核心：支援小檔案一次性載入與大檔案記憶體分塊防爆串流機制。
    """
    # Derived 256-bit Key from user text input (將輸入的文字金鑰雜湊為 256 位元組的 AES 密鑰)
    key_bytes = hashlib.sha256(user_key_str.encode('utf-8')).digest()
    iv_bytes = key_bytes[:16]
    
    cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes))
    encryptor = cipher.encryptor()
    padder = padding.PKCS7(128).padder()
    
    # [Mode 1]: Small File Mode (一次性讀寫模式)
    if file_mode == 1:
        with open(file_path, 'rb') as f:
            file_bytes = f.read() # Read entire file into RAM (一次性整份吃進記憶體，檔案大於 20MB 時嚴禁使用)
            padded_data = padder.update(file_bytes) + padder.finalize()
            raw_cipher = encryptor.update(padded_data) + encryptor.finalize()
        with open(file_path + ".enc", 'wb') as r:
            r.write(raw_cipher)
        print(f"Encrypted success! File saved as: {file_path}.enc")
            
    # [Mode 2]: Large File Streaming Mode (大檔案記憶體分塊防爆串流)
    elif file_mode == 2:
        with open(file_path, 'rb') as f_in, open(file_path + ".enc", 'wb') as f_out:
            chunk_size = 64 * 1024 # 64KB per block buffer (每次僅讀取 64KB 快取，完美保護高畫質影片或大檔案不塞爆 RAM)
            while True:
                chunk = f_in.read(chunk_size)
                if not chunk:
                    break
                # CRITICAL: Do NOT pad individual chunks during stream loop (分塊時絕不能單獨填充，否則檔案會直接損壞)
                padded_chunk = padder.update(chunk)
                encrypted_chunk = encryptor.update(padded_chunk)
                f_out.write(encrypted_chunk)
                
            # Append padding at the absolute end of file stream (在整份檔案的最末尾，一次性灌入 PKCS7 剩餘填充)
            final_padding = padder.finalize()
            final_chunk = encryptor.update(final_padding) + encryptor.finalize()
            f_out.write(final_chunk)
            
        print(f"Big file encrypted success! File saved as: {file_path}.enc")
        

# =====================================================================
# MODULE 5: FILE DECRYPTION SYSTEM (進階檔案安全解密系統)
# =====================================================================

def file_decoder(file_path, user_key_str, file_mode):
    """
    Decrypt an encrypted file, automatically resolve extensions, and block malicious keys.
    檔案解密核心：包含副檔名動態還原、密碼錯誤安全清除機制，並整合 Windows 快取衝突防禦。
    """
    key_bytes = hashlib.sha256(user_key_str.encode('utf-8')).digest()
    iv_bytes = key_bytes[:16]
    cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv_bytes))
    decryptor = cipher.decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    
    # ── ✨ DYNAMIC FILENAME RESOLUTION (全自動檔名與副檔名還原拆解演算法) ──
    normalized_path = os.path.normpath(file_path)
    if normalized_path.endswith(".enc"):
        clean_path = normalized_path.replace(".enc", "") # 抹除加密的 .enc 尾巴
    else:
        clean_path = normalized_path
        
    base_name, file_ext = os.path.splitext(clean_path) # 正確切分出「主檔名」與原副檔名（如 .png）
    
    if not file_ext or file_ext == "":
        output_path = clean_path + ".decrypted"
    else:
        output_path = f"{base_name}_restored{file_ext}" # 自動組合出 xxx_restored.png，讓檔案可以直接點開
        
    # [Mode 1]: Small File Decryption Mode (一次性讀寫解密)
    if file_mode == 1:
        with open(file_path, 'rb') as f:
            file_bytes = f.read()
        try:
            # Execute decryption & stripping padding (解密並解開 PKCS7 填充物)
            decrypted_data = decryptor.update(file_bytes) + decryptor.finalize()
            raw_plain = unpadder.update(decrypted_data) + unpadder.finalize()
        except Exception:
            print("❌ Decryption Failed! Invalid Key or Corrupted File. (解密失敗：金鑰錯誤或檔案格式損壞)")
            return
            
        with open(output_path, 'wb') as r:
            r.write(raw_plain)
        print(f"Decrypted success! Saved as: {output_path}")
            
    # [Mode 2]: Large File Decryption Mode (大檔案串流分塊解密)
    elif file_mode == 2:
        try:
            with open(file_path, 'rb') as f_in, open(output_path, 'wb') as f_out:
                chunk_size = 64 * 1024
                while True:
                    chunk = f_in.read(chunk_size)
                    if not chunk:
                        break
                    decrypted_chunk = decryptor.update(chunk)
                    f_out.write(decrypted_chunk)
                final_decrypted = decryptor.finalize()
                f_out.write(final_decrypted)
                
                # ── ✨ CRITICAL BUFFER SYNC (強制作業系統將快取排空直接寫入硬碟，避開 Windows 快取未即時落盤而噴 FileNotFoundError 的問題) ──
                f_out.flush()
                os.fsync(f_out.fileno())
                
            # ── ✨ MANUAL BLOCK TRUNCATION (大檔案尾巴填充塊手動物理裁剪機制) ──
            with open(output_path, 'r+b') as f_patch:
                f_patch.seek(-1, 2) # 定位到檔案的最後一個 Byte
                last_byte = f_patch.read(1)
                padding_length = int(last_byte[0]) # 該位元組數值即代表當初加密時填充的垃圾長度
                
                # Security boundary check (邊界特徵防範：如果密碼錯誤，算出來的長度會爆出 1~16 範圍，拋出錯誤進行物理攔截)
                if padding_length > 16 or padding_length < 1:
                    raise ValueError
                        
                # Cut off padding tails (移除非實體資料的尾巴，完美還原二進位制原始大小)
                f_patch.seek(0, 2)
                current_size = f_patch.tell()
                f_patch.truncate(current_size - padding_length)
            print(f"File decrypted success! Saved as: {output_path}")
            
        except Exception:
            # Anti-Residual Mitigation: Erase corrupted decrypted outputs if operation fails
            # (例外狀況安全機制：密碼輸入錯誤時，立刻自動把硬碟裡無法讀取的損壞二進制殘留檔砍掉，防止垃圾留存在使用者硬碟中)
            print("❌ Decryption Failed! Invalid Key or Corrupted File.")
            if os.path.exists(output_path):
                os.remove(output_path)


# =====================================================================
# MODULE 6: INTERACTIVE USER INTERFACE LOOP (主選單互動操作介面迴圈)
# =====================================================================
current_key = None
current_iv = None
cipher_text = None
saved_password = ""
choice = 0

while True:
    print("\n---Cypher security system---")
    print("1.cypher input and check security strongth ")
    print("2.cypher encryption(aes)")
    print("3.cypher decryption(aes)")
    print("4.Base64 encoder/Decoder tool")
    print("5.hash(sha256 or MD5) your text")
    print("6.file_encrypted system!")
    print("7.file_decrypted system!")
    print("8.end system")
    
    # Global menu selection guard (主選單非法輸入防呆，防止使用者亂輸入英文字母導致整隻程式閃退)
    try:
        choice = int(input("Pls input the choice (1-8)\n>"))
    except ValueError:
        print("Invalid input! pls enter a Number between 1-8")
        continue
        
    # FUNCTION 1: PASSWORD STRENGTH CHECK (密碼強度檢查分支)
    if choice == 1:
        print("->into the cypher check system")
        user_input = input("pls enter the password to check\n>")
        if cypherchecker(user_input):
            saved_password = user_input
            print("Password saved successfully! Ready for encryption\n")
        else:
            saved_password = user_input
            print("Password saved successfully! Ready for encryption\n")
            print("Warning! Password is weak , is easy to break\n")
        
    # FUNCTION 2: STRING AES ENCRYPTION (字串加密分支)
    elif choice == 2:
        print("->into the cypher encrypt(aes) system\n")
        print("[1] Encrypt the password from choice 1")
        print("[2] Manually input other plain text")
        try:
            enc_target = int(input("Select what to encrypt(1-2):\n>"))
        except ValueError:
            print("Invalid input! Returning to main menu.\n")
            continue
        if enc_target == 1:
            if saved_password == "":
                print("Error! Pls go to choice 1 to enter a password first.\n")
                continue
            text_to_encrypt = saved_password
        elif enc_target == 2:
            text_to_encrypt = input("Please enter the plain text you want to encrypt:\n>")
        else:
            print("Invalid choice!\n")
            continue
            
        try:
            print("[1] type key what you want(plain)")
            print("[2] Let system make a key for you")
            key_modes = int(input("Select the keymode you want(1 or 2)\n>"))
        except ValueError:
            print("Invalid input! Returning to main menu")
            continue
            
        if key_modes == 1:
            user_key = input("Please set a custom text key for encryption:\n>")
            cipher_text, current_key, current_iv = cypher_encoder(1, text_to_encrypt, user_key)
        elif key_modes == 2:
            cipher_text, current_key, current_iv = cypher_encoder(2, text_to_encrypt)
        print("Encryption success!\n")
        print(f"Your encrypted cipher text(Hex):\n{cipher_text}\nKey(Hex):\n{current_key}\nIV(Hex):\n{current_iv}\n")
          
    # FUNCTION 3: STRING AES DECRYPTION (字串解密分支)
    elif choice == 3:
        print("->into the cypher decrypt(aes) system\n")
        print("[1] Directly decrypt using previous session data")
        print("[2] Manually input Ciphertext, Key, and IV")
        try:
            sub_choice = int(input("Select decryption mode(1-2): "))
        except ValueError:
            print("Invalid input! Please enter 1 or 2")
            continue
            
        if sub_choice == 1:
            if cipher_text is None:
                print("Error! No cipher text found. Pls run choice 2 to encrypt first.\n")
            else:
                try:
                    decrypted_password = cypher_decoder(2, cipher_text, current_key, current_iv)
                    print("Decryption success!\n")
                    print(f"The original password is: {decrypted_password}\n")
                except Exception as e:
                    print(f"Decryption failed: {e}")
        elif sub_choice == 2:
            own_cipher = input("please input the cipher you want to decrypt!\n>").strip()
            print("\n[1] Input a plain text key (system will auto-hash it)")
            print("[2] Input full hex Key and Hex IV manually")
            
            try:
                sec_mode = int(input("Select your key mode (1 or 2):\n>"))
            except ValueError:
                print("Invalid input! Returning to main menu.\n")
                continue
                
            if sec_mode == 1:
                own_key = input("Please input your plain text key:\n>")
                own_iv = input("Optional Hex IV (Leave empty for default):\n>")
            elif sec_mode == 2:
                own_key = input("Please input your full hex key:\n>")
                own_iv = input("Please input custom Hex IV:\n>")
                if own_iv == "":
                    print("Error: HEX IV cannot be empty in mode 2!\n")
                    continue
            else:
                print("Invalid choice\n")
                continue    
                
            try:
                decrypted_password = cypher_decoder(sec_mode, own_cipher, own_key, own_iv)        
                print("Decryption success!\n")
                print(f"The original text is: {decrypted_password}\n")       
            except Exception as e:
                print(f"\n❌ Error: {e} (Check if Key/IV/Hex format is correct!)\n")
                continue
          
    # FUNCTION 4: BASE64 UTILITY (Base64編解碼分支)
    elif choice == 4:
        print("into base64 encoder/decoder system!")
        print("[1] Base64 Encoder")
        print("[2] Base64 Decoder")
        try:
            b64_choice = int(input("Choose an option(1 or 2)\n>"))
            if b64_choice == 1:
                result = base64_encoder(input("what you want to encode?\n>"))
                print(f"\nEncoded Base64: {result}")
            elif b64_choice == 2:
                user_input = input("Enter Base64 to decode:")
                result = Base64_decoder(user_input)
                print(f"\nDecoded Base64: {result}")
            else:
                print("Invalid input, Returning to the main menu")
        except Exception as e:
            print(f"Base64 error: {e}")
            continue
            
    # FUNCTION 5: SHA256 / MD5 HASH UTILITY (單向雜湊分支)
    elif choice == 5:
        print("into hash plain text system!")
        print("pls choose the algorithms you want to use")
        print("[1] sha256")
        print("[2] MD5")
        try:
            algorithms_choice = int(input("which algorithms you want to use?\n>"))
            if algorithms_choice == 1:
                user_hash_input = hash_tool(input("what you want to hash?\n>"), 1)
            elif algorithms_choice == 2:
                user_hash_input = hash_tool(input("what you want to hash?\n>"), 2)
            print(f"your hash result here ~ {user_hash_input}")
        except ValueError:
            print("pls enter 1 or 2")
            continue
            
    # FUNCTION 6: FILE ENCRYPTION INTERFACE (檔案安全加密分支)
    elif choice == 6:
        print("wellcome to the file_encrypted system!")
        print("please choose the file mode that which suit the size of file")
        print("[1] small file mode (read once，suit file<20MB)")
        print("[2] big file mode(chunk streaming suitable files>20MB)")
        try:
            file_choice = int(input("please input your choice(1 or 2)\n>"))
            if file_choice != 1 and file_choice != 2:
                print("Invalid choice please input 1 or 2")
                continue
        except ValueError:
            print("Invalid input back to the main menu")
            continue
            
        # UI Boundary Guard 1: Automatic quotation stripping (防呆：利用雙重剝皮剝掉 Windows 拖曳路徑帶來的前後雙引號與多餘空白)
        user_path = input("Please input the file path you want to encrypt:\n>").strip().strip('"')
        user_key = input("Please input your encryption text key:\n>")
        
        # UI Boundary Guard 2: Real-time file system checking (防呆：檢查檔案是否實體存在，避免無效路徑導致底層 open() 中斷)
        if not os.path.exists(user_path):
            print("Error: File not found! Please check your file path.\n")
            continue
            
        # UI Boundary Guard 3: Out-of-Memory Interception (核心防護：限制大檔案不可選 Mode 1，逼迫使用分塊串流機制避免 RAM 爆掉)
        file_size_mb = os.path.getsize(user_path) / (1024 * 1024)
        if file_choice == 1 and file_size_mb > 20:
            print(f"\n❌ Warning! File size is {file_size_mb:.2f}MB, which is larger than 20MB!")
            print("Please use [2] Big file mode to prevent Out of Memory error!\n")
            continue
            
        if file_choice == 1:
            print("into the small file mode(<20MB)")
            file_encoder(user_path, user_key, 1)
        elif file_choice == 2:
            print("into the big file mode(>20MB)")
            file_encoder(user_path, user_key, 2)
        
    # FUNCTION 7: FILE DECRYPTION INTERFACE (檔案安全解密分支)
    elif choice == 7:
        print("Wellcome to the file_decrypted system!")
        print("please choose the file mode that the encrypted file used")
        print("[1] small file mode (suited file<20MB)")
        print("[2] big file mode (suited files>20MB)")
        try:
            file_choice = int(input("please input your choice(1 or 2)\n>"))
            if file_choice != 1 and file_choice != 2:
                print("Invalid choice please input 1 or 2")
                continue
        except ValueError:
            print("Invalid input back to the main menu")
            continue
            
        user_path = input("Please input the file path you want to decrypt(e.g. xxx.enc):\n>").strip().strip('"')
        user_key = input("Please input the Key text you want!:\n>")
        
        if not os.path.exists(user_path):
            print("Error: file not found! Please check your file path.\n")
            continue
            
        file_size_mb = os.path.getsize(user_path) / (1024 * 1024)
        if file_choice == 1 and file_size_mb > 25:
            print(f"\nWarning! Encrypted file size is {file_size_mb:.2f}MB!")
            print("This is too big for mode 1 Please use [2] Big file mode to decrypted!\n")
            continue 
            
        if file_choice == 1:
            print("into the small mode decrypter...")
            file_decoder(user_path, user_key, 1) 
        elif file_choice == 2:
            print("into the big file mode decrypter...")
            file_decoder(user_path, user_key, 2) 
            
    # FUNCTION 8: SHUTDOWN SYSTEM (安全關閉系統分支)
    elif choice == 8:
        print("end the system\n")
        print("bye!!! uwu")
        break
    else:
        print("error choice, pls input(1~8)\n")
        