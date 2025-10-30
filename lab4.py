from Crypto.Cipher import DES, DES3, AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

def ajustar_clave(clave, size):
    clave = clave.encode('utf-8')
    if len(clave) < size:
        clave += get_random_bytes(size - len(clave))
    elif len(clave) > size:
        clave = clave[:size]
    return clave

def cifradoDES(clave, vector, texto):
    clave = ajustar_clave(clave, 8)
    print(clave.hex())
    iv = ajustar_clave(vector, 8)
    print(iv.hex())
    cipher = DES.new(clave, DES.MODE_CBC, iv)
    texto_bytes = texto.encode('utf-8')
    cifrado = cipher.encrypt(pad(texto_bytes, DES.block_size))
    print(cifrado.hex())
    return cifrado

def cifradoDES3(clave, vector, texto):
    clave = ajustar_clave(clave, 24)
    print(clave.hex())
    iv = ajustar_clave(vector, 8)
    print(iv.hex())
    cipher = DES3.new(clave, DES3.MODE_CBC, iv)
    texto_bytes = texto.encode('utf-8')
    cifrado = cipher.encrypt(pad(texto_bytes, DES3.block_size))
    print(cifrado.hex())
    return cifrado

def cifradoAES(clave, vector, texto):
    clave = ajustar_clave(clave, 32)
    print(clave.hex())
    iv = ajustar_clave(vector, 16)
    print(iv.hex())
    cipher = AES.new(clave, AES.MODE_CBC, iv)
    texto_bytes = texto.encode('utf-8')
    cifrado = cipher.encrypt(pad(texto_bytes, AES.block_size))
    print(cifrado.hex())
    return cifrado

def descifradoDES(clave, vector, texto):
    clave = ajustar_clave(clave, 8)
    print(clave.hex())
    iv = ajustar_clave(vector, 8)
    print(iv.hex())
    cipher = DES.new(clave, DES.MODE_CBC, iv)
    texto_bytes = bytes.fromhex(texto)
    descifrado = unpad(cipher.decrypt(texto_bytes), DES.block_size)
    print(descifrado.decode('utf-8'))

def descifradoDES3(clave, vector, texto):
    clave = ajustar_clave(clave, 24)
    print(clave.hex())
    iv = ajustar_clave(vector, 8)
    print(iv.hex())
    cipher = DES3.new(clave, DES3.MODE_CBC, iv)
    texto_bytes = bytes.fromhex(texto)
    descifrado = unpad(cipher.decrypt(texto_bytes), DES3.block_size)
    print(descifrado.decode('utf-8'))

def descifradoAES(clave, vector, texto):
    clave = ajustar_clave(clave, 32)
    print(clave.hex())
    iv = ajustar_clave(vector, 16)
    print(iv.hex())
    cipher = AES.new(clave, AES.MODE_CBC, iv)
    texto_bytes = bytes.fromhex(texto)
    descifrado = unpad(cipher.decrypt(texto_bytes), AES.block_size)
    print(descifrado.decode('utf-8'))

def main():

    clave = input("Ingrese la clave: ")
    vector = input("Ingrese el Vector de Inicialización: ")
    texto = input("Ingrese el texto a cifrar o descifrar: ")

    print("\n¿Qué algoritmo desea utilizar?\n")
    print("1. Algoritmo DES.")
    print("2. Algoritmo DES3.")
    print("3. Algoritmo AES.")
    algoritmo = input("Seleccione una opción: ")

    if algoritmo == "1":
        print("Cifrado de algoritmo DES: ",cifradoDES(clave, vector, texto))
        print("Descifrado de algoritmo DES: ",descifradoDES(clave, vector, texto))

    elif algoritmo == "2":
        print("Cifrado de algoritmo DES3: ",cifradoDES3(clave, vector, texto))
        print("Descifrado de algoritmo DES3: ",descifradoDES3(clave, vector, texto))

    elif algoritmo == "3":
        print("Cifrado de algoritmo AES: ",cifradoAES(clave, vector, texto))
        print("Descifrado de algoritmo AES: ",descifradoDES3(clave, vector, texto))

    else:
        print("Opción no válida.")

if __name__ == "__main__":
    main()
