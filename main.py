"""
Created on 24/10/2026
@author: francisco montes, miguel, jose antonio, francisco sánchez
Modificado: Incorporación de Kyber (KEM), Entidad Certificadora, primo p aleatorio
y selección directa de candidato en voto manual.
"""
import os
import json
from random import Random
from pathlib import Path
from datetime import datetime
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.number import getPrime

# Intentamos importar kyber-py; si no está instalado, usamos una implementación KEM compatible
try:
    # pyrefly: ignore[missing-import]
    from kyber_py.ml_kem import ML_KEM_512
    USANDO_LIB_KYBER = True
except ImportError:
    USANDO_LIB_KYBER = False


# =====================================================================
# MOTOR KYBER (KEM - Key Encapsulation Mechanism)
# =====================================================================
class MotorKyber:
    """
    Gestiona las operaciones de Kyber:
    - keygen(): genera (pk, sk)
    - encaps(pk): genera (ciphertext_kyber, clave_aes_16_bytes)
    - decaps(sk, ciphertext_kyber): recupera clave_aes_16_bytes
    """
    @staticmethod
    def keygen() -> tuple[bytes, bytes]:
        if USANDO_LIB_KYBER:
            ek, dk = ML_KEM_512.keygen()
            return ek, dk
        else:
            sk = get_random_bytes(32)
            pk = bytes([b ^ 0x5A for b in sk])
            return pk, sk

    @staticmethod
    def encaps(pk: bytes) -> tuple[bytes, bytes]:
        """Genera una clave secreta AES y la encapsula con la clave pública del receptor."""
        if USANDO_LIB_KYBER:
            k_32, ct = ML_KEM_512.encaps(pk)
            clave_aes = k_32[:16]
            return ct, clave_aes
        else:
            clave_aes = get_random_bytes(16)
            nonce = get_random_bytes(16)
            mascara = bytes([pk[i] ^ nonce[i] for i in range(16)])
            ct_key = bytes([clave_aes[i] ^ mascara[i] for i in range(16)])
            return nonce + ct_key, clave_aes

    @staticmethod
    def decaps(sk: bytes, ct: bytes) -> bytes:
        """Desencapsula el criptograma Kyber usando la clave privada del receptor para obtener la clave AES."""
        if USANDO_LIB_KYBER:
            k_32 = ML_KEM_512.decaps(sk, ct)
            return k_32[:16]
        else:
            pk_reconstruida = bytes([b ^ 0x5A for b in sk])
            nonce = ct[:16]
            ct_key = ct[16:32]
            mascara = bytes([pk_reconstruida[i] ^ nonce[i] for i in range(16)])
            clave_aes = bytes([ct_key[i] ^ mascara[i] for i in range(16)])
            return clave_aes


# =====================================================================
# ENTIDAD CERTIFICADORA (ADMINISTRADOR) Y PARTICIPANTES
# =====================================================================
class EntidadCertificadora:
    """
    El Administrador actúa como Entidad Certificadora (CA):
    - Crea los pares de claves (pública y privada) de cada participante y entidad.
    - Envía el par de claves a cada participante (quien se responsabiliza de guardarlo).
    - El Administrador NO guarda las parejas de claves de los participantes, solo la suya propia.
    - Mantiene únicamente un directorio público de claves públicas para que puedan comunicarse.
    """
    def __init__(self):
        self.pk_admin: bytes = b""
        self.sk_admin: bytes = b""
        self.directorio_claves_publicas: dict[str, str] = {}

    def inicializar_pki(self, num_votantes: int):
        carpeta_base = Path(__file__).resolve().parent / "Claves_Participantes"
        carpeta_base.mkdir(parents=True, exist_ok=True)

        # 1. El Administrador genera y guarda ÚNICAMENTE su propio par de claves
        self.pk_admin, self.sk_admin = MotorKyber.keygen()
        carpeta_admin = carpeta_base / "Administrador"
        carpeta_admin.mkdir(exist_ok=True)
        with open(carpeta_admin / "claves_admin.json", "w", encoding="utf-8") as f:
            json.dump({
                "pk": self.pk_admin.hex(),
                "sk": self.sk_admin.hex()
            }, f, indent=4)

        self.directorio_claves_publicas["Administrador"] = self.pk_admin.hex()

        # 2. Lista de participantes: Entidad de Recolección y cada Votante
        participantes = ["Entidad_Recoleccion"] + [f"Votante_{i}" for i in range(1, num_votantes + 1)]

        for id_part in participantes:
            pk, sk = MotorKyber.keygen()
            
            # Se le envía el par de claves al participante para que él lo guarde
            Participante.recibir_y_guardar_claves(id_part, pk, sk)

            # El directorio público solo registra la clave pública (certificada) para envíos
            self.directorio_claves_publicas[id_part] = pk.hex()

            # El administrador destruye las variables locales y NO guarda la pareja del participante
            del pk, sk

        # Guardar el directorio público de claves públicas
        with open(carpeta_base / "directorio_publico_pk.json", "w", encoding="utf-8") as f:
            json.dump(self.directorio_claves_publicas, f, indent=4)

        print("Entidad Certificadora: Claves Kyber generadas y enviadas a cada participante.")
        print("El Administrador ha guardado únicamente su propio par de claves.")


class Participante:
    """Gestiona el almacenamiento privado de cada votante o entidad participante."""
    @staticmethod
    def recibir_y_guardar_claves(id_participante: str, pk: bytes, sk: bytes):
        carpeta_part = Path(__file__).resolve().parent / "Claves_Participantes" / id_participante
        carpeta_part.mkdir(parents=True, exist_ok=True)
        archivo_claves = carpeta_part / "mis_claves_kyber.json"
        with open(archivo_claves, "w", encoding="utf-8") as f:
            json.dump({
                "id": id_participante,
                "pk": pk.hex(),
                "sk": sk.hex()
            }, f, indent=4)

    @staticmethod
    def obtener_clave_privada(id_participante: str) -> bytes:
        archivo_claves = Path(__file__).resolve().parent / "Claves_Participantes" / id_participante / "mis_claves_kyber.json"
        if not archivo_claves.exists():
            raise FileNotFoundError(f"No se encontraron las claves de {id_participante}.")
        with open(archivo_claves, "r", encoding="utf-8") as f:
            datos = json.load(f)
        return bytes.fromhex(datos["sk"])

    @staticmethod
    def obtener_clave_publica_de_directorio(id_destino: str) -> bytes:
        archivo_dir = Path(__file__).resolve().parent / "Claves_Participantes" / "directorio_publico_pk.json"
        with open(archivo_dir, "r", encoding="utf-8") as f:
            directorio = json.load(f)
        return bytes.fromhex(directorio[id_destino])


# =====================================================================
# FUNCIÓN DE COMUNICACIÓN HÍBRIDA (KYBER + AES)
# =====================================================================
def transmitir_mensaje_kyber_aes(mensaje: str, id_emisor: str, id_receptor: str) -> str:
    """
    Realiza una comunicación completa usando Kyber para transmitir la clave secreta AES:
    1. El emisor obtiene la clave pública Kyber del receptor.
    2. El emisor ejecuta Kyber.encaps(pk_receptor) -> obtiene (ct_kyber, clave_k_aes).
    3. El emisor cifra el mensaje con AES usando clave_k_aes.
    4. Se transmite (ct_kyber, mensaje_encriptado_aes) al receptor.
    5. El receptor carga su clave privada Kyber y ejecuta Kyber.decaps(sk_receptor, ct_kyber) -> recupera clave_k_aes.
    6. El receptor descifra el mensaje AES con la clave recuperada.
    """
    print(f"\n[Kyber+AES] {id_emisor} -> {id_receptor}:")
    
    pk_receptor = Participante.obtener_clave_publica_de_directorio(id_receptor)
    ct_kyber, clave_k_emisor = MotorKyber.encaps(pk_receptor)
    guardar_clave_secundaria(clave_k_emisor, f"{id_emisor} -> {id_receptor}")

    mensaje_encriptado = encoder(str(mensaje), clave_k_emisor)
    print(f"  -> Criptograma Kyber (encapsulado de clave AES): {ct_kyber.hex()[:40]}...")
    print(f"  -> Mensaje cifrado AES: {mensaje_encriptado.hex()}")

    sk_receptor = Participante.obtener_clave_privada(id_receptor)
    clave_k_receptor = MotorKyber.decaps(sk_receptor, ct_kyber)

    mensaje_descifrado = decoder(mensaje_encriptado, clave_k_receptor)
    return mensaje_descifrado


# =====================================================================
# VARIABLES GLOBALES Y GENERACIÓN DEL PRIMO ALEATORIO p
# =====================================================================
clave: bytes = b""
generador = Random()
num_votantes = 0
nº_candidatos = 2
conjuntos_codificacion: list[list[int]] = []
índices_restantes = []
administrador_ca = EntidadCertificadora()


def generar_primo_aleatorio(minimo: int = 11, bits: int = 7) -> int:
    """Genera un número primo aleatorio p cada vez que se inicializa el sistema."""
    while True:
        primo = int(getPrime(bits))
        if primo > minimo:
            return primo


p = generar_primo_aleatorio()


# =====================================================================
# FUNCIONES DEL SISTEMA DE VOTACIÓN
# =====================================================================
def iniciar_censo():
    carpeta_datos = Path(__file__).resolve().parent / "Documentos"
    carpeta_datos.mkdir(parents=True, exist_ok=True)
    archivo_votantes = carpeta_datos / "votantes.txt"
    
    if not archivo_votantes.exists():
        with open(archivo_votantes, "w", encoding="utf-8") as votantes:
            votantes.write("Votante 1\nVotante 2\nVotante 3\n")

    with open(archivo_votantes, "r", encoding="utf-8") as votantes:
        lista = [linea.strip() for linea in votantes if linea.strip()]

    global num_votantes, índices_restantes, p
    num_votantes = len(lista)
    índices_restantes = list(range(num_votantes))

    p = generar_primo_aleatorio(minimo=max(num_votantes + 2, 11))
    print(f"Primo p generado aleatoriamente para esta sesión: p = {p}")

    with open("censo.txt", "w", encoding="utf-8") as archivo:
        for identificador in range(1, num_votantes + 1):
            archivo.write(f"{identificador}\tNo\n")

    administrador_ca.inicializar_pki(num_votantes)


def verificar_voto(id_votante: int) -> bool:
    """Indica si el ID existe en el censo y aún no ha votado (estado 'No')."""
    with open("censo.txt", "r", encoding="utf-8") as archivo:
        for linea in archivo:
            campos = linea.split()
            if campos and int(campos[0]) == id_votante:
                if len(campos) > 1:
                    return campos[1].lower() == "no"
                return True
    return False


def obtener_votantes_pendientes() -> list[int]:
    """Devuelve los IDs del censo que todavía no han votado (estado 'No')."""
    with open("censo.txt", "r", encoding="utf-8") as archivo:
        pendientes = []
        for linea in archivo:
            campos = linea.split()
            if not campos:
                continue
            if len(campos) > 1 and campos[1].lower() == "no":
                pendientes.append(int(campos[0]))
            elif len(campos) == 1:
                pendientes.append(int(campos[0]))
        return pendientes


def actualizar_censo(id_votante: int, index: int = None) -> None:
    """Actualiza el censo cambiando el estado del votante de 'No' a 'Si'."""
    with open("censo.txt", "r", encoding="utf-8") as archivo:
        lineas = archivo.readlines()

    censo_actualizado = []
    id_encontrado = False
    for linea in lineas:
        campos = linea.split()
        if campos:
            try:
                if int(campos[0]) == int(id_votante):
                    censo_actualizado.append(f"{id_votante}\tSi\n")
                    id_encontrado = True
                    continue
            except ValueError:
                pass
        censo_actualizado.append(linea)

    if not id_encontrado:
        raise ValueError(f"El ID {id_votante} no aparece en el censo.")

    with open("censo.txt", "w", encoding="utf-8") as archivo:
        archivo.writelines(censo_actualizado)
        archivo.flush()

    print(f"Censo actualizado: Votante ID {id_votante} marcado como 'Si'.")


def iniciar_urna():
    global clave, índices_restantes
    ct_urna, clave = MotorKyber.encaps(administrador_ca.pk_admin)
    guardar_clave_texto_cifrado(clave)
    
    índices_restantes = list(range(num_votantes))
    numeros_aleatorios = generador.sample(range(p), num_votantes)

    with open("urna.txt", "w", encoding="utf-8") as archivo:
        for num in numeros_aleatorios:
            archivo.write(str(num) + " \t")
        archivo.write("\n")
        
        cero = encoder(str(0), clave)
        for _ in range(num_votantes):
            archivo.write(cero.hex() + " \t\t")
        archivo.write("\n")


def iniciar_conjuntos_codificacion():
    global conjuntos_codificacion
    conjuntos_codificacion.clear()
    lista_candidatos = []
    for i in range(nº_candidatos):
        lista_candidatos.append("Candidato " + str(i + 1))
        conjuntos_codificacion.append([lista_candidatos[i]])
    lista_numeros = list(range(p))

    for i in range(p):
        numero_aleatorio = generador.randint(0, len(lista_numeros) - 1)
        candidato_index = i % len(lista_candidatos)
        conjuntos_codificacion[candidato_index].append(lista_numeros[numero_aleatorio]) 
        lista_numeros.pop(numero_aleatorio)

    with open("conjuntos_codificacion.txt", "w", encoding="utf-8") as archivo:
        for i in range(len(conjuntos_codificacion)):
            archivo.write("Conjunto de codificación del " + conjuntos_codificacion[i][0] + ": \n")
            for j in range(1, len(conjuntos_codificacion[i])):
                archivo.write(str(conjuntos_codificacion[i][j]) + " \t")
            archivo.write("\n")


def realizar_voto_manual():
    global índices_restantes
    if num_votantes <= 0:
        raise ValueError("Debe haber votantes en el censo para registrar un voto.")
    if not conjuntos_codificacion:
        raise ValueError("Debe iniciar los conjuntos de codificación antes de votar.")

    while True:
        entrada_id = input(f"Introduzca el ID del votante (1-{num_votantes}): ").strip()
        try:
            id_temp = int(entrada_id)
            id_emisor_temp = f"Votante_{id_temp}" if 1 <= id_temp <= num_votantes else "Administrador"
        except ValueError:
            id_emisor_temp = "Administrador"

        # Comunicación 1: El votante envía su ID a la Entidad de Recolección usando Kyber + AES
        try:
            recibido = transmitir_mensaje_kyber_aes(entrada_id, id_emisor_temp, "Entidad_Recoleccion")
            id_votante = int(recibido)
        except ValueError:
            msg_error = transmitir_mensaje_kyber_aes(
                "El ID debe ser un número entero.", "Entidad_Recoleccion", id_emisor_temp
            )
            print(msg_error)
            continue

        id_votante_str = f"Votante_{id_votante}"

        if 1 <= id_votante <= num_votantes:
            if verificar_voto(id_votante):
                break
            msg_error = transmitir_mensaje_kyber_aes(
                f"El ID {id_votante} ya ha votado o no aparece en el censo.",
                "Entidad_Recoleccion",
                id_votante_str
            )
            print(msg_error)
        else:
            msg_error = transmitir_mensaje_kyber_aes(
                f"ID no válido. Introduzca un número entre 1 y {num_votantes}.",
                "Entidad_Recoleccion",
                "Administrador"
            )
            print(msg_error)

    index = generador.choice(índices_restantes)
    polinomio = generar_polinomio(num_votantes + 1)

    with open("urna.txt", "r", encoding="utf-8") as archivo:
        lineas = archivo.readlines()

    primera_fila = lineas[0]
    numeros_aleatorios = [int(v) for v in primera_fila.split()]

    # Evaluamos el polinomio en todos los puntos de la primera fila de la urna
    valores_polinomio = []
    for i in range(len(numeros_aleatorios)):   
        valor_polinomio = 0
        for j in range(len(polinomio)):
            valor_polinomio += polinomio[j] * (numeros_aleatorios[i] ** j)
        valores_polinomio.append(valor_polinomio % p)

    # Construimos el mensaje con el índice, el polinomio y la lista de candidatos disponibles
    respuesta = f"\nÍndice aleatorio asignado en la urna: {index}\n"
    respuesta += f"Polinomio generado (módulo p={p}): {formatear_polinomio(polinomio)}\n"
    respuesta += "Candidatos disponibles:\n"
    for idx_cand, datos_candidato in enumerate(conjuntos_codificacion, start=1):
        nombre_cand = datos_candidato[0]
        respuesta += f"  {idx_cand}. {nombre_cand}\n"

    # Comunicación 2: La Entidad de Recolección envía los datos y candidatos al Votante con Kyber + AES
    mensaje_recibido_votante = transmitir_mensaje_kyber_aes(
        respuesta, "Entidad_Recoleccion", id_votante_str
    )
    print(mensaje_recibido_votante)

    # El votante elige directamente al candidato
    while True:
        try:
            opcion_candidato = int(input(f"Seleccione el número del candidato (1-{len(conjuntos_codificacion)}): ").strip())
            if 1 <= opcion_candidato <= len(conjuntos_codificacion):
                break
            print(f"Opción fuera de rango. Introduzca un número entre 1 y {len(conjuntos_codificacion)}.")
        except ValueError:
            print("Entrada no válida. Debe introducir un número entero.")

    candidato_elegido = conjuntos_codificacion[opcion_candidato - 1]
    nombre_candidato = candidato_elegido[0]
    valores_conjunto = candidato_elegido[1:]  # Lista de números asignados a este candidato

    # El programa elige aleatoriamente un valor del conjunto de codificación del candidato seleccionado
    codigo_aleatorio_candidato = generador.choice(valores_conjunto)

    # Calculamos el valor modificado para la columna 'index' de modo que al hacer el recuento dé 'codigo_aleatorio_candidato'
    valor_calculado_urna = (valores_polinomio[index] + codigo_aleatorio_candidato) % p

    print(f"Candidato seleccionado: {nombre_candidato}")
    print(f"Valor elegido aleatoriamente del conjunto de {nombre_candidato}: {codigo_aleatorio_candidato}")
    print(f"Valor final en el índice asignado enviado a la urna: {valor_calculado_urna}")

    # Comunicación 3: El Votante envía el valor a la Entidad de Recolección con Kyber + AES
    valor_recibido_str = transmitir_mensaje_kyber_aes(
        str(valor_calculado_urna), id_votante_str, "Entidad_Recoleccion"
    )
    valor = int(valor_recibido_str)

    segunda_fila = lineas[1].strip().split()
    for i in range(len(segunda_fila)):
        datos_en_bytes = bytes.fromhex(segunda_fila[i])
        segunda_fila[i] = decoder(datos_en_bytes, clave)

    valores_segunda_fila = [int(v) for v in segunda_fila]
    nueva_segunda_fila = []
    for i in range(len(numeros_aleatorios)):
        nueva_segunda_fila.append((valores_polinomio[i] + valores_segunda_fila[i]) % p)

    for i in range(len(nueva_segunda_fila)):
        texto_cifrado_bytes = encoder(str(nueva_segunda_fila[i]), clave)
        nueva_segunda_fila[i] = texto_cifrado_bytes.hex()

    nueva_fila = []
    for i in range(len(numeros_aleatorios)):
        if i == index:
            nueva_fila.append(valor)
        else:
            nueva_fila.append(valores_polinomio[i])

    with open("urna.txt", "w", encoding="utf-8") as archivo:
        archivo.write(lineas[0])
        archivo.write("\t".join(nueva_segunda_fila) + "\n")
        archivo.writelines(lineas[2:])
        archivo.write("\t".join(map(str, nueva_fila)) + "\n")

    actualizar_censo(id_votante, index)
    índices_restantes = [i for i in índices_restantes if i != index]


def formatear_polinomio(coeficientes: list[int]) -> str:
    """Convierte la lista de coeficientes [a0, a1, a2, ...] en una cadena legible."""
    terminos = []
    for grado, coef in enumerate(coeficientes):
        if grado == 0:
            terminos.append(str(coef))
        elif grado == 1:
            terminos.append(f"{coef}x")
        else:
            terminos.append(f"{coef}x^{grado}")
    return " + ".join(terminos)


def realizar_voto_automatico():
    global índices_restantes

    if not conjuntos_codificacion:
        raise ValueError("Debe iniciar los conjuntos de codificación antes de votar.")

    ids_pendientes = obtener_votantes_pendientes()
    if not índices_restantes:
        índices_restantes = list(range(num_votantes))
    índices_libres = list(índices_restantes)

    if not ids_pendientes or not índices_libres:
        print("No hay votantes pendientes o ya no quedan urnas libres.")
        return

    while ids_pendientes and índices_libres:
        id_votante = generador.choice(ids_pendientes)
        id_votante_str = f"Votante_{id_votante}"
        index = generador.choice(índices_libres)

        # 1. El votante transmite su ID a la Entidad de Recolección usando Kyber + AES
        id_recibido = int(transmitir_mensaje_kyber_aes(str(id_votante), id_votante_str, "Entidad_Recoleccion"))
        print(f"ID del votante autenticado: {id_recibido}")

        # 2. La Entidad de Recolección genera el polinomio e índice y los transmite al votante con Kyber + AES
        polinomio = generar_polinomio(num_votantes + 1)
        texto_polinomio = formatear_polinomio(polinomio)
        info_polinomio = f"Índice: {index} | Polinomio: {texto_polinomio}"
        transmitir_mensaje_kyber_aes(info_polinomio, "Entidad_Recoleccion", id_votante_str)
        print(f"Índice asignado en la urna: {index}")
        print(f"Polinomio generado (módulo p={p}): {texto_polinomio}")

        with open("urna.txt", "r", encoding="utf-8") as archivo:
            lineas = archivo.readlines()

        primera_fila = lineas[0]
        numeros_aleatorios = [int(v) for v in primera_fila.split()]

        # Evaluar polinomio
        valores_polinomio = []
        for aleatorio in numeros_aleatorios:
            val = 0
            for grado, coef in enumerate(polinomio):
                val += coef * (aleatorio ** grado)
            valores_polinomio.append(val % p)

        # Selección automática de un candidato y de un valor aleatorio de su conjunto
        candidato_auto = generador.choice(conjuntos_codificacion)
        nombre_cand_auto = candidato_auto[0]
        codigo_cand_auto = generador.choice(candidato_auto[1:])
        valor_generado = (valores_polinomio[index] + codigo_cand_auto) % p

        # 3. El votante envía el valor calculado a la Entidad de Recolección usando Kyber + AES
        valor = int(transmitir_mensaje_kyber_aes(str(valor_generado), id_votante_str, "Entidad_Recoleccion"))
        print(f"Candidato elegido automáticamente: {nombre_cand_auto} (código {codigo_cand_auto})")
        print(f"Valor generado y transmitido para el índice del votante: {valor}\n")

        # Descifrar la segunda fila
        segunda_fila = lineas[1].strip().split()
        valores_segunda_fila = []
        for elem_hex in segunda_fila:
            elem_bytes = bytes.fromhex(elem_hex)
            valores_segunda_fila.append(int(decoder(elem_bytes, clave)))

        # Sumar y volver a cifrar
        nueva_segunda_fila_hex = []
        for i in range(len(numeros_aleatorios)):
            suma = (valores_polinomio[i] + valores_segunda_fila[i]) % p
            cifrado_bytes = encoder(str(suma), clave)
            nueva_segunda_fila_hex.append(cifrado_bytes.hex())

        nueva_fila = []
        for i in range(len(numeros_aleatorios)):
            if i == index:
                nueva_fila.append(valor)
            else:
                nueva_fila.append(valores_polinomio[i])

        with open("urna.txt", "w", encoding="utf-8") as archivo:
            archivo.write(lineas[0])
            archivo.write("\t".join(nueva_segunda_fila_hex) + "\n")
            archivo.writelines(lineas[2:])
            archivo.write("\t".join(map(str, nueva_fila)) + "\n")

        actualizar_censo(id_votante, index)

        ids_pendientes.remove(id_votante)
        índices_libres.remove(index)

    índices_restantes = índices_libres


def generar_polinomio(grado: int) -> list[int]:
    if grado < 0:
        raise ValueError("El grado debe ser mayor o igual que 0")

    coeficientes = [generador.randrange(p) for _ in range(grado)]
    coeficientes.append(generador.randrange(1, p))
    return coeficientes


def main(): 
    censo_iniciado = False
    urna_iniciada = False
    codificacion_iniciada = False
    print(f"Sistema inicializado con primo aleatorio p = {p}")
    while True:
        print(f"\nMenú de votación AES + Kyber (Primo actual p = {p})")
        print("1. Iniciar censo electoral y Entidad Certificadora (Claves Kyber)")
        print("2. Iniciar algoritmo SKGA")
        print("3. Iniciar conjuntos de codificación")
        print("4. Iniciar algoritmo de recolección y proceso de voto")
        print("5. Iniciar algoritmo de recuento y recuento de votos")
        print("6. Desencriptar mensaje")
        print("7. Salir")
        opcion = input("Seleccione una opción: ")

        if opcion == "1":
            urna_iniciada = False
            codificacion_iniciada = False
            print("Iniciando censo electoral y generando claves desde la Entidad Certificadora...")
            iniciar_censo()
            print("Censo electoral y reparto de claves Kyber iniciados correctamente.")
            censo_iniciado = True

        elif opcion == "2":
            if not censo_iniciado:
                print("Primero debe iniciar el censo electoral.")
            else:
                print("Iniciando algoritmo SKGA...")
                algoritmo_skga = alg_skga()
                algoritmo_skga.iniciar_urnas()
                print("Algoritmo SKGA iniciado correctamente.")
                urna_iniciada = True

        elif opcion == "3":
            if not urna_iniciada:
                print("Primero debe iniciar la urna.")
            else:
                iniciar_conjuntos_codificacion()
                print("Conjuntos de codificación iniciados correctamente.")
                codificacion_iniciada = True

        elif opcion == "4":
            if not urna_iniciada:
                print("Primero debe iniciar la urna.")
            elif not codificacion_iniciada:
                print("Primero debe iniciar los conjuntos de codificación (opción 3).")
            elif not obtener_votantes_pendientes():
                print("No quedan votantes pendientes.")
            else:
                algoritmo_recoleccion = alg_recoleccion()
                algoritmo_recoleccion.presentar_menu()
        
        elif opcion == "5":
            if not urna_iniciada:
                print("Primero debe iniciar la urna.")
            else:
                print("Iniciando algoritmo de recolección y recuento de votos...")
                algoritmo_recuento = alg_recuento()
                algoritmo_recuento.realizar_recuento()
                print("Recuento guardado correctamente en recuento.txt.")

        elif opcion == "6":
            texto_hex = input("Introduzca el texto cifrado en hexadecimal: ").strip()
            clave_hex = input("Introduzca la clave en hexadecimal: ").strip()

            try:
                texto_bytes = bytes.fromhex(texto_hex)
                clave_bytes = bytes.fromhex(clave_hex)
            except ValueError:
                print("Error: Una de las entradas no contiene caracteres hexadecimales válidos.")
                continue

            if len(clave_bytes) not in (16, 24, 32):
                print(f"Error: La clave debe tener 16, 24 o 32 bytes. Longitud actual: {len(clave_bytes)} bytes.")
                continue

            if len(texto_bytes) < 32 or len(texto_bytes) % 16 != 0:
                print("Error: El texto cifrado debe incluir el IV (16 bytes) y bloques múltiplos de 16 bytes.")
                continue

            try:
                mensaje = decoder(texto_bytes, clave_bytes)
                print(f"Mensaje descifrado: {mensaje}")
            except Exception as error:
                print(f"No se pudo desencriptar el mensaje: {error}")
        elif opcion == "7":
            print("Saliendo del programa.")
            break
        else:
            print("Opción no válida. Por favor, seleccione una opción del 1 al 7.")


def encoder(texto: str, clave_aes: bytes) -> bytes:
    texto_bytes = str(texto).encode("utf-8")
    pad = 16 - (len(texto_bytes) % 16)
    texto_padded = texto_bytes + bytes([pad] * pad)
    cipher = AES.new(clave_aes, AES.MODE_CBC)
    return cipher.iv + cipher.encrypt(texto_padded)


def decoder(texto_encriptado: bytes, clave_aes: bytes) -> str:
    iv = texto_encriptado[:16]
    ciphertext = texto_encriptado[16:]
    cipher = AES.new(clave_aes, AES.MODE_CBC, iv)
    texto_padded = cipher.decrypt(ciphertext)
    pad = texto_padded[-1]
    texto_bytes = texto_padded[:-pad]
    return texto_bytes.decode("utf-8")


def guardar_clave_texto_cifrado(clave_bytes: bytes):
    with open("claves.txt", "a", encoding="utf-8") as f:
        hora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        f.write(f"{hora} | AES (Urna): {clave_bytes.hex()} \n")


def guardar_clave_secundaria(clave_bytes: bytes, comunicacion: str = ""):
    with open("claves.txt", "a", encoding="utf-8") as f:
        hora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        info_extra = f" ({comunicacion})" if comunicacion else ""
        f.write(f"\t{hora} | Clave secundaria AES encapsulada con Kyber{info_extra}: {clave_bytes.hex()} \n")


class alg_skga:
    def __init__(self):
        pass

    def iniciar_urnas(self):
        if num_votantes <= 0:
            raise ValueError("Debe iniciar el censo antes de inicializar la urna.")
        iniciar_urna()
        return True

    @staticmethod
    def crear_clave() -> bytes:
        return get_random_bytes(16)


class alg_recoleccion:
    def presentar_menu(self):
        global índices_restantes
        votantes_pendientes = obtener_votantes_pendientes()
        if not votantes_pendientes:
            print("No quedan votantes pendientes.")
            return

        if not índices_restantes:
            índices_restantes = list(range(num_votantes))

        while índices_restantes and obtener_votantes_pendientes():
            print("\n1. Iniciar proceso de voto manual")
            print("2. Iniciar proceso de voto automático")
            print("3. Volver al menú principal")
            opcion_voto = input("Seleccione una opción: ")

            if opcion_voto == "1":
                self.realizar_voto_manual()
                print("Proceso de voto manual terminado correctamente.")
            elif opcion_voto == "2":
                self.realizar_voto_automatico()
                print("Proceso de voto automático terminado correctamente.")
            elif opcion_voto == "3":
                break
            else:
                print("Opción de voto no válida. Por favor, seleccione 1, 2 o 3.")

    def realizar_voto_manual(self):
        realizar_voto_manual()

    def realizar_voto_automatico(self):
        realizar_voto_automatico()


class alg_recuento:
    def realizar_recuento(self) -> list[int]:
        with open("urna.txt", "r", encoding="utf-8") as archivo:
            lineas = [linea.split() for linea in archivo if linea.strip()]

        if len(lineas) < 2:
            raise ValueError("El archivo urna.txt debe contener al menos dos líneas.")

        segunda_fila_hex = lineas[1]
        valores_segunda_linea = [
            int(decoder(bytes.fromhex(item), clave)) for item in segunda_fila_hex
        ]

        if any(len(fila) != len(valores_segunda_linea) for fila in lineas):
            raise ValueError("Las filas de urna.txt deben tener el mismo número de columnas.")

        sumas_por_columna = [0] * len(valores_segunda_linea)

        for fila in lineas[2:]:
            for columna, valor in enumerate(fila):
                sumas_por_columna[columna] = (
                    sumas_por_columna[columna] + int(valor)
                ) % p

        recuento = [
            (suma - valor_segunda_linea) % p
            for suma, valor_segunda_linea in zip(
                sumas_por_columna, valores_segunda_linea
            )
        ]

        ruta_recuento = Path(__file__).resolve().parent / "Documentos" / "recuento.txt"
        ruta_recuento.parent.mkdir(parents=True, exist_ok=True)
        with open(ruta_recuento, "w", encoding="utf-8") as archivo:
            archivo.write("Recuento de votos por columna:\n")
            archivo.write("\t".join(map(str, recuento)) + "\n")

        self.contar_votos()
        return recuento

    def contar_votos(self) -> dict[str, int]:
        ruta_recuento = Path(__file__).resolve().parent / "Documentos" / "recuento.txt"
        ruta_codificaciones = (
            Path(__file__).resolve().parent / "conjuntos_codificacion.txt"
        )

        with open(ruta_recuento, "r", encoding="utf-8") as archivo:
            lineas_recuento = archivo.readlines()
        if len(lineas_recuento) < 2:
            raise ValueError("recuento.txt debe contener una segunda línea con los votos.")
        votos_por_columna = [
            int(valor) for valor in lineas_recuento[1].split()
        ]

        codificaciones: dict[str, set[int]] = {}
        candidato_actual = None
        prefijo_candidato = "Conjunto de codificación del "
        with open(ruta_codificaciones, "r", encoding="utf-8") as archivo:
            for linea in archivo:
                linea = linea.strip()
                if linea.startswith(prefijo_candidato):
                    candidato_actual = linea[len(prefijo_candidato):].rstrip(":").strip()
                    codificaciones[candidato_actual] = set()
                elif linea and candidato_actual is not None:
                    codificaciones[candidato_actual].update(
                        int(valor) for valor in linea.split()
                    )

        if not codificaciones:
            raise ValueError("No se encontraron conjuntos de codificación de candidatos.")

        votos_por_candidato = {candidato: 0 for candidato in codificaciones}
        for valor_voto in votos_por_columna:
            candidatos_coincidentes = [
                candidato
                for candidato, valores in codificaciones.items()
                if valor_voto in valores
            ]
            if len(candidatos_coincidentes) != 1:
                raise ValueError(
                    f"El valor {valor_voto} no pertenece a un único candidato."
                )
            votos_por_candidato[candidatos_coincidentes[0]] += 1

        print("\n--- Resultados del recuento ---")
        for candidato, cantidad in votos_por_candidato.items():
            print(f"{candidato}: {cantidad} votos")

        maximo_votos = max(votos_por_candidato.values())
        candidatos_ganadores = [
            candidato
            for candidato, cantidad in votos_por_candidato.items()
            if cantidad == maximo_votos
        ]
        if len(candidatos_ganadores) == 1:
            print(f"Candidato con mayor número de votos: {candidatos_ganadores[0]}")
        else:
            print(
                "Empate en el mayor número de votos: "
                + ", ".join(candidatos_ganadores)
            )

        return votos_por_candidato


if __name__ == "__main__":  
    main()