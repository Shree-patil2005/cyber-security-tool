from cryptography.fernet import Fernet

def generate_key():
    return Fernet.generate_key().decode()

def encrypt_text(text, key):
    try:
        f = Fernet(key.encode())
        encrypted = f.encrypt(text.encode())
        return encrypted.decode()
    except:
        return None

def decrypt_text(cipher, key):
    try:
        f = Fernet(key.encode())
        decrypted = f.decrypt(cipher.encode())
        return decrypted.decode()
    except:
        return None
