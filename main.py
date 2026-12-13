"""
Created on 24/10/2026
@author: francisco montes, miguel, jose antonio, francisco sánchez
Modificado: Incorporación de Kyber (KEM), Dilithium (ML-DSA-65) para firma de
certificados y comunicaciones, persistencia de certificados entre sesiones,
Shamir Secret Sharing desde cero (3/4), Junta Electoral, SKGA, SKRA y
detección de ataques sobre certificados JSON.
"""
import os
import json
from random import Random
from pathlib import Path
from datetime import datetime
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.number import getPrime
# pyrefly: ignore[missing-import]
from dilithium_py.ml_dsa import ML_DSA_65

# Intentamos importar kyber-py; si no está instalado, usamos una implementación KEM compatible
try:
    # pyrefly: ignore[missing-import]
    from kyber_py.ml_kem import ML_KEM_512
    USANDO_LIB_KYBER = True
except ImportError:
    USANDO_LIB_KYBER = False


# =====================================================================
# CONSTANTES Y EXCEPCIONES DE SEGURIDAD
# =====================================================================
NUM_MIEMBROS_JUNTA = 4
UMBRAL_JUNTA = 3
ENTIDADES_SISTEMA = ["SKGA", "Entidad_Recoleccion", "SKRA", "Entidad_Recuento"]
MIEMBROS_JUNTA_IDS = [f"Junta_Electoral_{i}" for i in range(1, NUM_MIEMBROS_JUNTA + 1)]

CARPETA_BASE_PROYECTO = Path(__file__).resolve().parent
CARPETA_CLAVES = CARPETA_BASE_PROYECTO / "Claves_Participantes"
ARCHIVO_DIRECTORIO_PUBLICO = CARPETA_CLAVES / "directorio_publico_pk.json"
ARCHIVO_TABLA_CLAVES_TXT = CARPETA_BASE_PROYECTO / "tabla_claves_publicas.txt"
ARCHIVO_CLAVES_ADMIN = CARPETA_CLAVES / "Administrador" / "claves_admin.json"


class ErrorCertificadoVotante(Exception):
    """Se lanza cuando un votante tiene una firma/certificado inválido (su voto no se cuenta)."""
    def __init__(self, entidad: str, mensaje: str):
        self.entidad = entidad
        super().__init__(mensaje)


class ErrorCertificadoJunta(Exception):
    """Se lanza cuando un único miembro de la Junta Electoral tiene firma/certificado inválido."""
    def __init__(self, entidad: str, mensaje: str):
        self.entidad = entidad
        super().__init__(mensaje)


class ErrorSeguridadCritico(Exception):
    """
    Se lanza cuando falla el certificado o firma de una entidad crítica
    (Administrador, algoritmos/entidades o 2+ miembros de la Junta Electoral).
    Detiene repentinamente el proceso electoral.
    """
    def __init__(self, entidad: str, mensaje: str):
        self.entidad = entidad
        super().__init__(mensaje)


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
# MOTOR DILITHIUM (ML-DSA-65 - Firma Digital Post-Cuántica)
# =====================================================================
class MotorDilithium:
    """Envoltorio sobre la librería dilithium-py (ML-DSA-65 / FIPS 204)."""
    @staticmethod
    def keygen() -> tuple[bytes, bytes]:
        return ML_DSA_65.keygen()

    @staticmethod
    def sign(sk_dilithium: bytes, datos: bytes) -> bytes:
        return ML_DSA_65.sign(sk_dilithium, datos)

    @staticmethod
    def verify(pk_dilithium: bytes, datos: bytes, firma: bytes) -> bool:
        try:
            return bool(ML_DSA_65.verify(pk_dilithium, datos, firma))
        except Exception:
            return False


# =====================================================================
# SHAMIR SECRET SHARING IMPLEMENTADO DESDE CERO (SIN LIBRERÍAS)
# =====================================================================
class ShamirSecretSharing:
    """
    Implementación desde cero del esquema de compartición de secretos de Shamir
    sobre el cuerpo finito F_P, donde P = 2^130 - 5 es un número primo mayor que 2^128
    para permitir particionar cualquier clave AES de 16 bytes sin pérdida de información.
    """
    PRIMO_SHAMIR = (1 << 130) - 5

    @staticmethod
    def inverso_modular(a: int, modulo: int) -> int:
        """Calcula a^(-1) mod modulo mediante el Algoritmo de Euclides Extendido."""
        a = a % modulo
        if a == 0:
            raise ZeroDivisionError("No existe inverso modular de 0.")
        t, nuevo_t = 0, 1
        r, nuevo_r = modulo, a
        while nuevo_r != 0:
            cociente = r // nuevo_r
            t, nuevo_t = nuevo_t, t - cociente * nuevo_t
            r, nuevo_r = nuevo_r, r - cociente * nuevo_r
        if r > 1:
            raise ValueError("El elemento no es invertible en este módulo.")
        if t < 0:
            t += modulo
        return t

    @staticmethod
    def evaluar_polinomio(coeficientes: list[int], x: int, modulo: int) -> int:
        """Evalúa f(x) = a_0 + a_1*x + ... + a_{t-1}*x^{t-1} (mod modulo) con regla de Horner."""
        resultado = 0
        for coef in reversed(coeficientes):
            resultado = (resultado * x + coef) % modulo
        return resultado

    @classmethod
    def dividir_secreto(
        cls, clave_bytes: bytes, umbral: int = UMBRAL_JUNTA, num_partes: int = NUM_MIEMBROS_JUNTA
    ) -> list[tuple[int, int]]:
        """
        Divide una clave de 16 bytes en `num_partes` participaciones (x, y)
        de forma que hagan falta al menos `umbral` partes para reconstruirla.
        """
        if umbral < 2 or umbral > num_partes:
            raise ValueError("El umbral debe cumplir 2 <= umbral <= num_partes.")

        secreto_entero = int.from_bytes(clave_bytes, byteorder="big")
        if secreto_entero >= cls.PRIMO_SHAMIR:
            raise ValueError("El secreto supera el módulo primo de Shamir.")

        # Coeficientes: a_0 = secreto, a_1..a_{umbral-1} aleatorios en [1, P-1]
        coeficientes = [secreto_entero]
        for _ in range(umbral - 1):
            coef_aleatorio = (int.from_bytes(os.urandom(17), byteorder="big") % (cls.PRIMO_SHAMIR - 1)) + 1
            coeficientes.append(coef_aleatorio)

        particiones: list[tuple[int, int]] = []
        for x in range(1, num_partes + 1):
            y = cls.evaluar_polinomio(coeficientes, x, cls.PRIMO_SHAMIR)
            particiones.append((x, y))

        return particiones

    @classmethod
    def reconstruir_secreto(cls, particiones: list[tuple[int, int]], longitud_bytes: int = 16) -> bytes:
        """
        Reconstruye la clave original evaluando el polinomio interpolador de Lagrange en x = 0:
            f(0) = sum_j ( y_j * prod_{m != j} (-x_m) / (x_j - x_m) ) mod P
        """
        if len(particiones) < UMBRAL_JUNTA:
            raise ValueError(f"Se necesitan al menos {UMBRAL_JUNTA} particiones para reconstruir el secreto.")

        xs = [p_item[0] for p_item in particiones]
        if len(set(xs)) != len(xs):
            raise ValueError("Las particiones contienen coordenadas x duplicadas.")

        secreto_reconstruido = 0
        modulo = cls.PRIMO_SHAMIR

        for j, (xj, yj) in enumerate(particiones):
            numerador = 1
            denominador = 1
            for m, (xm, _) in enumerate(particiones):
                if m == j:
                    continue
                numerador = (numerador * (-xm)) % modulo
                denominador = (denominador * (xj - xm)) % modulo

            lagrange_j = (numerador * cls.inverso_modular(denominador, modulo)) % modulo
            secreto_reconstruido = (secreto_reconstruido + yj * lagrange_j) % modulo

        return secreto_reconstruido.to_bytes(longitud_bytes, byteorder="big")


# =====================================================================
# ENTIDAD CERTIFICADORA (ADMINISTRADOR) Y PARTICIPANTES (KYBER + DILITHIUM)
# =====================================================================
class EntidadCertificadora:
    """
    El Administrador actúa como Entidad Certificadora (CA):
    - Crea los pares de claves Kyber (KEM) y Dilithium (firma) de cada entidad y participante.
    - Firma con su clave privada Dilithium cada certificado: (id, pk_kyber, pk_dilithium).
    - Envía el par de claves y su firma a cada entidad (que las guarda en su propia carpeta).
    - El Administrador NO guarda las claves privadas de los demás participantes, solo las suyas.
    - Conserva las claves entre ejecuciones del programa salvo que se pulse 'Iniciar certificados'.
    """
    def __init__(self):
        self.pk_kyber_admin: bytes = b""
        self.sk_kyber_admin: bytes = b""
        self.pk_dilithium_admin: bytes = b""
        self.sk_dilithium_admin: bytes = b""
        self.firma_admin: bytes = b""
        self.directorio_claves_publicas: dict[str, dict[str, str]] = {}

    @staticmethod
    def construir_payload_certificado(id_entidad: str, pk_kyber_hex: str, pk_dilithium_hex: str) -> bytes:
        """Datos exactos que firma la Entidad Certificadora: id, clave pública Kyber y clave pública Dilithium."""
        return f"{id_entidad}|{pk_kyber_hex}|{pk_dilithium_hex}".encode("utf-8")

    def _firmar_certificado(self, id_entidad: str, pk_kyber: bytes, pk_dilithium: bytes) -> bytes:
        payload = self.construir_payload_certificado(id_entidad, pk_kyber.hex(), pk_dilithium.hex())
        return MotorDilithium.sign(self.sk_dilithium_admin, payload)

    def inicializar_pki(self, num_votantes_pki: int):
        CARPETA_CLAVES.mkdir(parents=True, exist_ok=True)
        self.directorio_claves_publicas = {}

        # 1. El Administrador genera y guarda ÚNICAMENTE sus propios pares de claves (Kyber + Dilithium)
        self.pk_kyber_admin, self.sk_kyber_admin = MotorKyber.keygen()
        self.pk_dilithium_admin, self.sk_dilithium_admin = MotorDilithium.keygen()
        self.firma_admin = self._firmar_certificado(
            "Administrador", self.pk_kyber_admin, self.pk_dilithium_admin
        )

        carpeta_admin = CARPETA_CLAVES / "Administrador"
        carpeta_admin.mkdir(parents=True, exist_ok=True)
        with open(ARCHIVO_CLAVES_ADMIN, "w", encoding="utf-8") as f:
            json.dump({
                "id": "Administrador",
                "pk_kyber": self.pk_kyber_admin.hex(),
                "sk_kyber": self.sk_kyber_admin.hex(),
                "pk_dilithium": self.pk_dilithium_admin.hex(),
                "sk_dilithium": self.sk_dilithium_admin.hex(),
                "firma": self.firma_admin.hex()
            }, f, indent=4)

        self.directorio_claves_publicas["Administrador"] = {
            "id": "Administrador",
            "pk_kyber": self.pk_kyber_admin.hex(),
            "pk_dilithium": self.pk_dilithium_admin.hex(),
            "firma": self.firma_admin.hex()
        }

        # 2. Lista de todas las entidades: algoritmos, miembros de la Junta Electoral y votantes
        participantes = (
            ENTIDADES_SISTEMA
            + MIEMBROS_JUNTA_IDS
            + [f"Votante_{i}" for i in range(1, num_votantes_pki + 1)]
        )

        for id_part in participantes:
            pk_k, sk_k = MotorKyber.keygen()
            pk_d, sk_d = MotorDilithium.keygen()
            firma_cert = self._firmar_certificado(id_part, pk_k, pk_d)

            # Se envían las claves y su firma a la entidad para que ella las almacene
            Participante.recibir_y_guardar_claves(id_part, pk_k, sk_k, pk_d, sk_d, firma_cert)

            # Tabla pública de claves públicas firmadas (id + pk_kyber + pk_dilithium + firma CA)
            self.directorio_claves_publicas[id_part] = {
                "id": id_part,
                "pk_kyber": pk_k.hex(),
                "pk_dilithium": pk_d.hex(),
                "firma": firma_cert.hex()
            }

            # El administrador no retiene claves privadas ajenas
            del pk_k, sk_k, pk_d, sk_d, firma_cert

        # Guardar la tabla de claves públicas firmadas en JSON y en TXT
        with open(ARCHIVO_DIRECTORIO_PUBLICO, "w", encoding="utf-8") as f:
            json.dump(self.directorio_claves_publicas, f, indent=4)

        self.guardar_tabla_claves_publicas_txt(self.directorio_claves_publicas)

        print("Entidad Certificadora: Claves Kyber + Dilithium y certificados firmados generados correctamente.")
        print(f"Tabla de claves públicas firmadas guardada en: {ARCHIVO_TABLA_CLAVES_TXT.name}")
        print(f"Entidades certificadas: Administrador, {', '.join(ENTIDADES_SISTEMA)}, "
              f"Junta_Electoral_1..{NUM_MIEMBROS_JUNTA} y Votante_1..{num_votantes_pki}.")

    @staticmethod
    def guardar_tabla_claves_publicas_txt(directorio: dict[str, dict[str, str]]) -> None:
        """
        Guarda el archivo tabla_claves_publicas.txt con las columnas separadas por ' | '
        y los nombres de columna alineados exactamente sobre el inicio de cada columna:
            ID | PK_KYBER | PK_DILITHIUM | FIRMA_DIGITAL
        """
        entradas = list(directorio.values())
        ancho_id = max([len("ID")] + [len(e["id"]) for e in entradas])
        ancho_pk_k = max([len("PK_KYBER")] + [len(e["pk_kyber"]) for e in entradas])
        ancho_pk_d = max([len("PK_DILITHIUM")] + [len(e["pk_dilithium"]) for e in entradas])

        with open(ARCHIVO_TABLA_CLAVES_TXT, "w", encoding="utf-8") as f:
            f.write(
                f"{'ID'.ljust(ancho_id)} | "
                f"{'PK_KYBER'.ljust(ancho_pk_k)} | "
                f"{'PK_DILITHIUM'.ljust(ancho_pk_d)} | "
                f"FIRMA_DIGITAL\n"
            )
            for entrada in entradas:
                f.write(
                    f"{entrada['id'].ljust(ancho_id)} | "
                    f"{entrada['pk_kyber'].ljust(ancho_pk_k)} | "
                    f"{entrada['pk_dilithium'].ljust(ancho_pk_d)} | "
                    f"{entrada['firma']}\n"
                )

    @staticmethod
    def leer_tabla_claves_publicas_txt() -> dict[str, dict[str, str]]:
        """
        Lee tabla_claves_publicas.txt línea a línea (separado por '|', omitiendo la cabecera)
        y devuelve un diccionario indexado por ID con sus claves públicas y su firma digital.
        """
        tabla: dict[str, dict[str, str]] = {}
        with open(ARCHIVO_TABLA_CLAVES_TXT, "r", encoding="utf-8") as f:
            for num_linea, linea in enumerate(f, start=1):
                linea_limpia = linea.strip()
                if not linea_limpia:
                    continue
                campos = [c.strip() for c in linea_limpia.split("|")]
                if num_linea == 1 and campos[0].upper() == "ID":
                    continue
                if len(campos) != 4:
                    # Formato corrompido en esa línea; se ignora o se marca inválida al verificar
                    continue
                id_ent, pk_k, pk_d, firma = campos
                tabla[id_ent] = {
                    "id": id_ent,
                    "pk_kyber": pk_k,
                    "pk_dilithium": pk_d,
                    "firma": firma,
                }
        return tabla

    def cargar_pki_existente(self, num_votantes_requeridos: int | None = None) -> bool:
        """
        Carga los certificados y claves guardados en la última sesión sin regenerarlos.
        No rechaza firmas alteradas al cargar, para que los posibles ataques sobre el TXT o JSON
        sean detectados durante las comprobaciones del proceso electoral.
        """
        if (
            not ARCHIVO_CLAVES_ADMIN.exists()
            or not ARCHIVO_DIRECTORIO_PUBLICO.exists()
            or not ARCHIVO_TABLA_CLAVES_TXT.exists()
        ):
            return False

        try:
            with open(ARCHIVO_CLAVES_ADMIN, "r", encoding="utf-8") as f:
                datos_admin = json.load(f)
            with open(ARCHIVO_DIRECTORIO_PUBLICO, "r", encoding="utf-8") as f:
                directorio = json.load(f)
            tabla_txt = self.leer_tabla_claves_publicas_txt()
        except (OSError, json.JSONDecodeError):
            return False

        campos_admin = {"pk_kyber", "sk_kyber", "pk_dilithium", "sk_dilithium", "firma"}
        if not isinstance(datos_admin, dict) or not campos_admin.issubset(datos_admin.keys()):
            return False

        if not isinstance(directorio, dict) or not tabla_txt:
            return False

        entidades_obligatorias = ["Administrador"] + ENTIDADES_SISTEMA + MIEMBROS_JUNTA_IDS
        if num_votantes_requeridos is not None:
            entidades_obligatorias += [f"Votante_{i}" for i in range(1, num_votantes_requeridos + 1)]

        campos_cert = {"id", "pk_kyber", "pk_dilithium", "firma"}
        for ent in entidades_obligatorias:
            if ent not in directorio or not isinstance(directorio[ent], dict):
                return False
            if not campos_cert.issubset(directorio[ent].keys()):
                return False
            if not Participante.ruta_archivo_claves(ent).exists():
                return False

        try:
            self.pk_kyber_admin = bytes.fromhex(datos_admin["pk_kyber"])
            self.sk_kyber_admin = bytes.fromhex(datos_admin["sk_kyber"])
            self.pk_dilithium_admin = bytes.fromhex(datos_admin["pk_dilithium"])
            self.sk_dilithium_admin = bytes.fromhex(datos_admin["sk_dilithium"])
            self.firma_admin = bytes.fromhex(datos_admin["firma"])
        except ValueError:
            # Si alguien corrompió el hex de firma en claves_admin.json, cargamos las claves válidas
            # y dejamos que la verificación de firma lo detecte como ataque crítico.
            try:
                self.pk_kyber_admin = bytes.fromhex(datos_admin["pk_kyber"])
                self.sk_kyber_admin = bytes.fromhex(datos_admin["sk_kyber"])
                self.pk_dilithium_admin = bytes.fromhex(datos_admin["pk_dilithium"])
                self.sk_dilithium_admin = bytes.fromhex(datos_admin["sk_dilithium"])
                self.firma_admin = b""
            except ValueError:
                return False

        self.directorio_claves_publicas = directorio
        return True


class Participante:
    """Gestiona el almacenamiento privado de claves (Kyber + Dilithium + firma) de cada entidad."""
    @staticmethod
    def ruta_archivo_claves(id_participante: str) -> Path:
        if id_participante == "Administrador":
            return ARCHIVO_CLAVES_ADMIN
        return CARPETA_CLAVES / id_participante / "mis_claves.json"

    @staticmethod
    def recibir_y_guardar_claves(
        id_participante: str,
        pk_kyber: bytes,
        sk_kyber: bytes,
        pk_dilithium: bytes,
        sk_dilithium: bytes,
        firma: bytes,
    ):
        carpeta_part = CARPETA_CLAVES / id_participante
        carpeta_part.mkdir(parents=True, exist_ok=True)

        # Limpiar archivo legado si existía de versiones anteriores
        archivo_antiguo = carpeta_part / "mis_claves_kyber.json"
        if archivo_antiguo.exists():
            try:
                archivo_antiguo.unlink()
            except OSError:
                pass

        archivo_claves = carpeta_part / "mis_claves.json"
        with open(archivo_claves, "w", encoding="utf-8") as f:
            json.dump({
                "id": id_participante,
                "pk_kyber": pk_kyber.hex(),
                "sk_kyber": sk_kyber.hex(),
                "pk_dilithium": pk_dilithium.hex(),
                "sk_dilithium": sk_dilithium.hex(),
                "firma": firma.hex()
            }, f, indent=4)

    @staticmethod
    def _leer_claves_privadas(id_participante: str) -> dict:
        archivo_claves = Participante.ruta_archivo_claves(id_participante)
        if not archivo_claves.exists():
            raise FileNotFoundError(f"No se encontraron las claves de {id_participante}.")
        with open(archivo_claves, "r", encoding="utf-8") as f:
            return json.load(f)

    @staticmethod
    def obtener_clave_privada_kyber(id_participante: str) -> bytes:
        datos = Participante._leer_claves_privadas(id_participante)
        return bytes.fromhex(datos["sk_kyber"])

    @staticmethod
    def obtener_clave_privada_dilithium(id_participante: str) -> bytes:
        datos = Participante._leer_claves_privadas(id_participante)
        return bytes.fromhex(datos["sk_dilithium"])

    @staticmethod
    def obtener_clave_privada(id_participante: str) -> bytes:
        return Participante.obtener_clave_privada_kyber(id_participante)

    @staticmethod
    def obtener_entrada_directorio(id_destino: str) -> dict[str, str]:
        with open(ARCHIVO_DIRECTORIO_PUBLICO, "r", encoding="utf-8") as f:
            directorio = json.load(f)
        return directorio[id_destino]

    @staticmethod
    def obtener_clave_publica_kyber_de_directorio(id_destino: str) -> bytes:
        entrada = Participante.obtener_entrada_directorio(id_destino)
        return bytes.fromhex(entrada["pk_kyber"])

    @staticmethod
    def obtener_clave_publica_dilithium_de_directorio(id_destino: str) -> bytes:
        entrada = Participante.obtener_entrada_directorio(id_destino)
        return bytes.fromhex(entrada["pk_dilithium"])

    @staticmethod
    def obtener_clave_publica_de_directorio(id_destino: str) -> bytes:
        return Participante.obtener_clave_publica_kyber_de_directorio(id_destino)


# =====================================================================
# CLASE JUNTA ELECTORAL (4 MIEMBROS CON CLAVES, FIRMA Y PARTICIÓN SHAMIR)
# =====================================================================
class MiembroJuntaElectoral:
    """
    Representa a un miembro individual de la Junta Electoral:
    - Posee sus propias claves públicas y privadas (Kyber + Dilithium) y su firma CA.
    - Guarda su partición (x, y) de la clave simétrica de la urna (Shamir 3/4).
    """
    def __init__(self, numero: int):
        self.numero = numero
        self.id_entidad = f"Junta_Electoral_{numero}"
        self.particion: tuple[int, int] | None = None

    @property
    def ruta_particion(self) -> Path:
        return CARPETA_CLAVES / self.id_entidad / "particion_shamir.json"

    def obtener_claves(self) -> dict[str, str]:
        return Participante._leer_claves_privadas(self.id_entidad)

    def guardar_particion(self, x: int, y: int) -> None:
        self.particion = (x, y)
        self.ruta_particion.parent.mkdir(parents=True, exist_ok=True)
        with open(self.ruta_particion, "w", encoding="utf-8") as f:
            json.dump({
                "id": self.id_entidad,
                "x": x,
                "y": str(y)
            }, f, indent=4)

    def cargar_particion(self) -> tuple[int, int] | None:
        if self.particion is not None:
            return self.particion
        if not self.ruta_particion.exists():
            return None
        try:
            with open(self.ruta_particion, "r", encoding="utf-8") as f:
                datos = json.load(f)
            self.particion = (int(datos["x"]), int(datos["y"]))
            return self.particion
        except (OSError, KeyError, ValueError, json.JSONDecodeError):
            return None

    def enviar_particion_a_skra(self) -> tuple[int, int]:
        """Envía de forma cifrada y firmada (Kyber + AES + Dilithium) su partición a SKRA."""
        particion = self.cargar_particion()
        if particion is None:
            raise ValueError(f"{self.id_entidad} no dispone de ninguna partición de clave guardada.")
        payload_json = json.dumps({"x": particion[0], "y": str(particion[1])})
        recibido_json = transmitir_mensaje_dilithium(payload_json, self.id_entidad, "SKRA")
        datos = json.loads(recibido_json)
        return int(datos["x"]), int(datos["y"])


class JuntaElectoral:
    """Agrupa a los 4 miembros de la Junta Electoral encargados de custodiar las particiones Shamir."""
    def __init__(self, num_miembros: int = NUM_MIEMBROS_JUNTA):
        self.miembros: dict[int, MiembroJuntaElectoral] = {
            i: MiembroJuntaElectoral(i) for i in range(1, num_miembros + 1)
        }

    def obtener_miembro(self, numero: int) -> MiembroJuntaElectoral:
        if numero not in self.miembros:
            raise ValueError(f"El miembro {numero} no pertenece a la Junta Electoral (1-{len(self.miembros)}).")
        return self.miembros[numero]


# =====================================================================
# VERIFICACIÓN DE CERTIFICADOS Y CONTROL DE ATAQUES
# =====================================================================
def verificar_certificado_entidad(id_entidad: str) -> bool:
    """
    Relee SIEMPRE tabla_claves_publicas.txt y los archivos JSON desde disco y verifica
    la firma Dilithium de la CA sobre (id, pk_kyber, pk_dilithium) para detectar cualquier
    alteración realizada sobre el TXT o sobre los JSON entre pasos del proceso electoral.
    """
    try:
        with open(ARCHIVO_CLAVES_ADMIN, "r", encoding="utf-8") as f:
            datos_admin = json.load(f)
        pk_dilithium_ca = bytes.fromhex(datos_admin["pk_dilithium"])

        # 1. Comprobar en tabla_claves_publicas.txt (id, claves públicas y firma digital)
        if not ARCHIVO_TABLA_CLAVES_TXT.exists():
            return False
        tabla_txt = EntidadCertificadora.leer_tabla_claves_publicas_txt()
        if id_entidad not in tabla_txt:
            return False

        entrada_txt = tabla_txt[id_entidad]
        if entrada_txt.get("id") != id_entidad:
            return False

        pk_k_txt = entrada_txt["pk_kyber"]
        pk_d_txt = entrada_txt["pk_dilithium"]
        firma_txt = bytes.fromhex(entrada_txt["firma"])

        bytes.fromhex(pk_k_txt)
        bytes.fromhex(pk_d_txt)

        payload_txt = EntidadCertificadora.construir_payload_certificado(
            id_entidad, pk_k_txt, pk_d_txt
        )
        if not MotorDilithium.verify(pk_dilithium_ca, payload_txt, firma_txt):
            return False

        # 2. Comprobar coherencia y firma en directorio_publico_pk.json
        with open(ARCHIVO_DIRECTORIO_PUBLICO, "r", encoding="utf-8") as f:
            directorio = json.load(f)

        if id_entidad not in directorio:
            return False

        entrada = directorio[id_entidad]
        if entrada.get("id") != id_entidad:
            return False

        pk_k_hex = entrada["pk_kyber"]
        pk_d_hex = entrada["pk_dilithium"]
        firma_dir = bytes.fromhex(entrada["firma"])

        if pk_k_hex != pk_k_txt or pk_d_hex != pk_d_txt or firma_dir != firma_txt:
            return False

        payload_dir = EntidadCertificadora.construir_payload_certificado(
            id_entidad, pk_k_hex, pk_d_hex
        )
        if not MotorDilithium.verify(pk_dilithium_ca, payload_dir, firma_dir):
            return False

        # 3. Verificamos también el JSON privado de la propia entidad (por si el ataque se hizo ahí)
        archivo_privado = Participante.ruta_archivo_claves(id_entidad)
        if not archivo_privado.exists():
            return False
        with open(archivo_privado, "r", encoding="utf-8") as f:
            datos_priv = json.load(f)

        if datos_priv.get("id") != id_entidad:
            return False
        if datos_priv.get("pk_kyber") != pk_k_hex or datos_priv.get("pk_dilithium") != pk_d_hex:
            return False

        firma_priv = bytes.fromhex(datos_priv["firma"])
        if firma_priv != firma_dir:
            return False
        if not MotorDilithium.verify(pk_dilithium_ca, payload_dir, firma_priv):
            return False

        if id_entidad == "Administrador" and pk_d_hex != datos_admin["pk_dilithium"]:
            return False

        return True
    except Exception:
        return False


def comprobar_entidad_en_tabla(id_entidad: str, contexto: str = "") -> None:
    """
    Comprueba en tabla_claves_publicas.txt (y JSON) el ID, las claves públicas y la firma
    digital del Administrador y de `id_entidad` antes de que dicha entidad actúe.
    """
    entidad_defectuosa = verificar_firma_existente(id_entidad, id_entidad)
    if entidad_defectuosa is not None:
        detalle = f"Alteración detectada en tabla_claves_publicas.txt / JSON ({contexto})" if contexto else "Alteración detectada en tabla_claves_publicas.txt / JSON"
        gestionar_fallo_firma(entidad_defectuosa, detalle)
    info = f" ({contexto})" if contexto else ""
    print(f"[Certificado verificado] {id_entidad}{info}: ID, claves públicas y firma correctos.")


def verificar_firma_existente(id_emisor: str, id_receptor: str) -> str | None:
    """
    Comprueba las firmas/certificados existentes de las entidades en juego en una comunicación
    (Administrador/CA, emisor y receptor).
    Devuelve el ID de la primera entidad cuya firma sea defectuosa, o None si todas son válidas.
    """
    entidades_a_comprobar = ["Administrador"]
    for ent in (id_emisor, id_receptor):
        if ent not in entidades_a_comprobar:
            entidades_a_comprobar.append(ent)

    for entidad in entidades_a_comprobar:
        if not verificar_certificado_entidad(entidad):
            return entidad
    return None


def contar_miembros_junta_defectuosos() -> list[str]:
    """Devuelve la lista de miembros de la Junta Electoral cuyos certificados JSON son inválidos."""
    return [m_id for m_id in MIEMBROS_JUNTA_IDS if not verificar_certificado_entidad(m_id)]


def gestionar_fallo_firma(entidad_defectuosa: str, detalle: str) -> None:
    """
    Aplica la política de respuesta ante ataques según qué entidad falló:
    - Votante: lanza ErrorCertificadoVotante (no se cuenta su voto, con mensaje de error).
    - Junta Electoral: si hay >= 2 miembros defectuosos (quedan < 3 válidos para 3/4),
      lanza ErrorSeguridadCritico (parada repentina). Si solo falla 1, lanza ErrorCertificadoJunta.
    - Resto de entidades (Administrador, SKGA, Entidad_Recoleccion, SKRA, Entidad_Recuento):
      lanza ErrorSeguridadCritico (parada repentina del proceso).
    """
    if entidad_defectuosa.startswith("Votante_"):
        raise ErrorCertificadoVotante(
            entidad_defectuosa,
            f"[ATAQUE/ERROR DE FIRMA] Certificado o firma defectuosa en '{entidad_defectuosa}' ({detalle}). "
            "Su voto NO será contabilizado."
        )

    if entidad_defectuosa.startswith("Junta_Electoral_"):
        defectuosos = contar_miembros_junta_defectuosos()
        if entidad_defectuosa not in defectuosos:
            defectuosos.append(entidad_defectuosa)
        max_fallos_tolerables = NUM_MIEMBROS_JUNTA - UMBRAL_JUNTA  # 4 - 3 = 1
        if len(defectuosos) > max_fallos_tolerables:
            raise ErrorSeguridadCritico(
                entidad_defectuosa,
                f"[ALERTA CRÍTICA DE SEGURIDAD] {len(defectuosos)} miembros de la Junta Electoral "
                f"tienen la firma defectuosa ({', '.join(defectuosos)}). "
                f"Es imposible alcanzar el acuerdo {UMBRAL_JUNTA}/{NUM_MIEMBROS_JUNTA}. "
                "El proceso electoral se detiene repentinamente."
            )
        raise ErrorCertificadoJunta(
            entidad_defectuosa,
            f"[ERROR DE FIRMA JUNTA] El miembro '{entidad_defectuosa}' tiene la firma defectuosa ({detalle}). "
            "Su partición es rechazada."
        )

    raise ErrorSeguridadCritico(
        entidad_defectuosa,
        f"[ALERTA CRÍTICA DE SEGURIDAD] Firma/certificado defectuoso detectado en la entidad crítica "
        f"'{entidad_defectuosa}' ({detalle}). El proceso electoral se detiene repentinamente."
    )


# =====================================================================
# FUNCIONES DE COMUNICACIÓN: KYBER+AES Y COMUNICACIÓN FIRMADA CON DILITHIUM
# =====================================================================
def transmitir_mensaje_kyber_aes(
    mensaje: str, id_emisor: str, id_receptor: str, devolver_paquete: bool = False
):
    """
    Realiza la transmisión cifrada con Kyber (KEM) + AES:
    1. El emisor encapsula una clave AES k usando la clave pública Kyber del receptor -> (^k, k).
    2. El emisor cifra el mensaje con AES -> AES(k, m).
    3. El receptor desencapsula ^k con su clave privada Kyber -> recupera k y descifra AES(k, m).
    Si devolver_paquete=True devuelve (mensaje_descifrado, mensaje_encriptado_aes, ct_kyber).
    """
    print(f"\n[Kyber+AES] {id_emisor} -> {id_receptor}:")

    pk_receptor = Participante.obtener_clave_publica_kyber_de_directorio(id_receptor)
    ct_kyber, clave_k_emisor = MotorKyber.encaps(pk_receptor)
    guardar_clave_secundaria(clave_k_emisor, f"{id_emisor} -> {id_receptor}")

    mensaje_encriptado = encoder(str(mensaje), clave_k_emisor)
    print(f"  -> Criptograma Kyber (^k): {ct_kyber.hex()[:40]}...")
    print(f"  -> Mensaje cifrado AES(k, m): {mensaje_encriptado.hex()[:64]}...")

    sk_receptor = Participante.obtener_clave_privada_kyber(id_receptor)
    clave_k_receptor = MotorKyber.decaps(sk_receptor, ct_kyber)

    mensaje_descifrado = decoder(mensaje_encriptado, clave_k_receptor)
    if devolver_paquete:
        return mensaje_descifrado, mensaje_encriptado, ct_kyber
    return mensaje_descifrado


def transmitir_mensaje_dilithium(mensaje: str, id_emisor: str, id_receptor: str) -> str:
    """
    Proceso completo de comunicación segura con firma digital Dilithium (ML-DSA-65):
    1. Comprueba los certificados firmados en el JSON de las entidades en juego (CA, emisor, receptor).
       Si alguno es defectuoso, actúa según la política de ataques (votante / junta / entidad crítica).
    2. Utiliza transmitir_mensaje_kyber_aes() para obtener (AES(k, m), ^k) y el mensaje descifrado.
    3. Firma con Dilithium las 2 piezas enviadas: (AES(k, m) || ^k) usando sk_dilithium del emisor.
    4. Verifica la firma Dilithium en recepción usando la pk_dilithium certificada del emisor.
    """
    # 1. Comprobar certificados existentes en el JSON de las entidades implicadas
    entidad_defectuosa = verificar_firma_existente(id_emisor, id_receptor)
    if entidad_defectuosa is not None:
        gestionar_fallo_firma(entidad_defectuosa, "Certificado alterado o inválido en JSON")

    # 2. Ejecutar transmisión cifrada Kyber + AES para obtener AES(k, m) y ^k
    mensaje_descifrado, mensaje_cifrado_aes, ct_kyber = transmitir_mensaje_kyber_aes(
        mensaje, id_emisor, id_receptor, devolver_paquete=True
    )

    # 3. Firmar con Dilithium las 2 cosas enviadas: AES(k, m) y ^k
    datos_a_firmar = mensaje_cifrado_aes + ct_kyber
    sk_dilithium_emisor = Participante.obtener_clave_privada_dilithium(id_emisor)
    firma_dilithium = MotorDilithium.sign(sk_dilithium_emisor, datos_a_firmar)
    print(f"  -> [Dilithium] Firma sobre (AES(k,m), ^k): {firma_dilithium.hex()[:40]}...")

    # 4. Verificar la firma Dilithium del mensaje con la clave pública certificada del emisor
    pk_dilithium_emisor = Participante.obtener_clave_publica_dilithium_de_directorio(id_emisor)
    if not MotorDilithium.verify(pk_dilithium_emisor, datos_a_firmar, firma_dilithium):
        gestionar_fallo_firma(id_emisor, "Firma Dilithium inválida sobre (AES(k,m), ^k)")

    print(f"  -> [Dilithium] Certificados y firma de {id_emisor} -> {id_receptor} verificados correctamente.")
    return mensaje_descifrado


# =====================================================================
# VARIABLES GLOBALES Y GENERACIÓN DEL PRIMO ALEATORIO p
# =====================================================================
clave_recoleccion: bytes = b""
generador = Random()
num_votantes = 0
nº_candidatos = 2
conjuntos_codificacion: list[list] = []
índices_restantes: list[int] = []
administrador_ca = EntidadCertificadora()
junta_electoral = JuntaElectoral(NUM_MIEMBROS_JUNTA)


def generar_primo_aleatorio(minimo: int = 11, bits: int = 7) -> int:
    """Genera un número primo aleatorio p cada vez que se inicializa el sistema."""
    while True:
        primo = int(getPrime(bits))
        if primo > minimo:
            return primo


p = generar_primo_aleatorio()


def obtener_lista_votantes_archivo() -> list[str]:
    carpeta_datos = CARPETA_BASE_PROYECTO / "Documentos"
    carpeta_datos.mkdir(parents=True, exist_ok=True)
    archivo_votantes = carpeta_datos / "votantes.txt"

    if not archivo_votantes.exists():
        with open(archivo_votantes, "w", encoding="utf-8") as votantes:
            votantes.write("Votante 1\nVotante 2\nVotante 3\n")

    with open(archivo_votantes, "r", encoding="utf-8") as votantes:
        return [linea.strip() for linea in votantes if linea.strip()]


# =====================================================================
# FUNCIONES DEL SISTEMA DE VOTACIÓN
# =====================================================================
def iniciar_certificados():
    """Botón explícito para generar/regenerar todas las claves y certificados firmados (PKI)."""
    lista = obtener_lista_votantes_archivo()
    cantidad_votantes = len(lista)
    administrador_ca.inicializar_pki(cantidad_votantes)


def iniciar_censo():
    lista = obtener_lista_votantes_archivo()

    global num_votantes, índices_restantes, p
    num_votantes = len(lista)
    índices_restantes = list(range(num_votantes))

    p = generar_primo_aleatorio(minimo=max(num_votantes + 2, 11))
    print(f"Primo p generado aleatoriamente para esta sesión: p = {p}")

    with open("censo.txt", "w", encoding="utf-8") as archivo:
        for identificador in range(1, num_votantes + 1):
            archivo.write(f"{identificador}\tNo\n")

    # Conservar certificados de la última sesión si existen; solo generar si no hay ninguno válido en disco
    if administrador_ca.cargar_pki_existente(num_votantes):
        print("Se utilizan los certificados y claves guardados de la última sesión.")
    else:
        print("No se encontraron certificados completos de una sesión anterior. Generando PKI inicial...")
        administrador_ca.inicializar_pki(num_votantes)

    # Comprobar certificado del Administrador al principio del proceso electoral
    comprobar_entidad_en_tabla("Administrador", "inicio del proceso electoral")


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


def actualizar_censo(id_votante: int, estado: str = "Si") -> None:
    """Actualiza el censo cambiando el estado del votante (p. ej. 'Si' o 'Anulado')."""
    with open("censo.txt", "r", encoding="utf-8") as archivo:
        lineas = archivo.readlines()

    censo_actualizado = []
    id_encontrado = False
    for linea in lineas:
        campos = linea.split()
        if campos:
            try:
                if int(campos[0]) == int(id_votante):
                    censo_actualizado.append(f"{id_votante}\t{estado}\n")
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

    print(f"Censo actualizado: Votante ID {id_votante} marcado como '{estado}'.")


def iniciar_urna(clave_urna: bytes):
    """Inicializa urna.txt con la clave simétrica generada por SKGA."""
    global índices_restantes
    guardar_clave_texto_cifrado(clave_urna)

    índices_restantes = list(range(num_votantes))
    numeros_aleatorios = generador.sample(range(p), num_votantes)

    with open("urna.txt", "w", encoding="utf-8") as archivo:
        for num in numeros_aleatorios:
            archivo.write(str(num) + " \t")
        archivo.write("\n")

        cero = encoder(str(0), clave_urna)
        for _ in range(num_votantes):
            archivo.write(cero.hex() + " \t\t")
        archivo.write("\n")


def iniciar_conjuntos_codificacion():
    """
    Genera los conjuntos de codificación para cada candidato usando 1..p-1.
    El valor 0 queda reservado para columnas sin voto o votos anulados por ataque.
    """
    comprobar_entidad_en_tabla("Administrador", "antes de iniciar conjuntos de codificación")
    global conjuntos_codificacion
    conjuntos_codificacion.clear()
    lista_candidatos = []
    for i in range(nº_candidatos):
        lista_candidatos.append("Candidato " + str(i + 1))
        conjuntos_codificacion.append([lista_candidatos[i]])

    lista_numeros = list(range(1, p))
    total_codigos = len(lista_numeros)

    for i in range(total_codigos):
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


def realizar_voto_manual() -> bool:
    """
    Proceso de voto manual usando comunicación firmada con Dilithium (Kyber + AES + ML-DSA-65).
    Devuelve True si el voto se contabilizó correctamente, False si fue rechazado por firma de votante.
    """
    global índices_restantes
    if num_votantes <= 0:
        raise ValueError("Debe haber votantes en el censo para registrar un voto.")
    if not conjuntos_codificacion:
        raise ValueError("Debe iniciar los conjuntos de codificación antes de votar.")

    try:
        comprobar_entidad_en_tabla("Entidad_Recoleccion", "antes de voto manual")
        while True:
            entrada_id = input(f"Introduzca el ID del votante (1-{num_votantes}): ").strip()
            try:
                id_temp = int(entrada_id)
                id_emisor_temp = f"Votante_{id_temp}" if 1 <= id_temp <= num_votantes else "Administrador"
            except ValueError:
                id_emisor_temp = "Administrador"

            # Comprobar ID, claves públicas y firma del votante en tabla_claves_publicas.txt antes de votar
            comprobar_entidad_en_tabla(id_emisor_temp, "antes de votar")

            # Comunicación 1: El votante envía su ID a la Entidad de Recolección con Kyber + AES + Dilithium
            try:
                recibido = transmitir_mensaje_dilithium(entrada_id, id_emisor_temp, "Entidad_Recoleccion")
                id_votante = int(recibido)
            except ValueError:
                msg_error = transmitir_mensaje_dilithium(
                    "El ID debe ser un número entero.", "Entidad_Recoleccion", id_emisor_temp
                )
                print(msg_error)
                continue

            id_votante_str = f"Votante_{id_votante}"

            if 1 <= id_votante <= num_votantes:
                if verificar_voto(id_votante):
                    break
                msg_error = transmitir_mensaje_dilithium(
                    f"El ID {id_votante} ya ha votado, fue anulado o no aparece en el censo.",
                    "Entidad_Recoleccion",
                    id_votante_str
                )
                print(msg_error)
            else:
                msg_error = transmitir_mensaje_dilithium(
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

        respuesta = f"\nÍndice aleatorio asignado en la urna: {index}\n"
        respuesta += f"Polinomio generado (módulo p={p}): {formatear_polinomio(polinomio)}\n"
        respuesta += "Candidatos disponibles:\n"
        for idx_cand, datos_candidato in enumerate(conjuntos_codificacion, start=1):
            nombre_cand = datos_candidato[0]
            respuesta += f"  {idx_cand}. {nombre_cand}\n"

        # Comunicación 2: La Entidad de Recolección envía los datos y candidatos al Votante con Dilithium
        mensaje_recibido_votante = transmitir_mensaje_dilithium(
            respuesta, "Entidad_Recoleccion", id_votante_str
        )
        print(mensaje_recibido_votante)

        # El votante elige directamente al candidato
        while True:
            try:
                opcion_candidato = int(
                    input(f"Seleccione el número del candidato (1-{len(conjuntos_codificacion)}): ").strip()
                )
                if 1 <= opcion_candidato <= len(conjuntos_codificacion):
                    break
                print(f"Opción fuera de rango. Introduzca un número entre 1 y {len(conjuntos_codificacion)}.")
            except ValueError:
                print("Entrada no válida. Debe introducir un número entero.")

        candidato_elegido = conjuntos_codificacion[opcion_candidato - 1]
        nombre_candidato = candidato_elegido[0]
        valores_conjunto = candidato_elegido[1:]

        codigo_aleatorio_candidato = generador.choice(valores_conjunto)
        valor_calculado_urna = (valores_polinomio[index] + codigo_aleatorio_candidato) % p

        print(f"Candidato seleccionado: {nombre_candidato}")
        print(f"Valor elegido aleatoriamente del conjunto de {nombre_candidato}: {codigo_aleatorio_candidato}")
        print(f"Valor final en el índice asignado enviado a la urna: {valor_calculado_urna}")

        # Comunicación 3: El Votante envía el valor a la Entidad de Recolección con Dilithium
        valor_recibido_str = transmitir_mensaje_dilithium(
            str(valor_calculado_urna), id_votante_str, "Entidad_Recoleccion"
        )
        valor = int(valor_recibido_str)

        segunda_fila = lineas[1].strip().split()
        for i in range(len(segunda_fila)):
            datos_en_bytes = bytes.fromhex(segunda_fila[i])
            segunda_fila[i] = decoder(datos_en_bytes, clave_recoleccion)

        valores_segunda_fila = [int(v) for v in segunda_fila]
        nueva_segunda_fila = []
        for i in range(len(numeros_aleatorios)):
            nueva_segunda_fila.append((valores_polinomio[i] + valores_segunda_fila[i]) % p)

        for i in range(len(nueva_segunda_fila)):
            texto_cifrado_bytes = encoder(str(nueva_segunda_fila[i]), clave_recoleccion)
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

        actualizar_censo(id_votante, "Si")
        índices_restantes = [i for i in índices_restantes if i != index]
        return True

    except ErrorCertificadoVotante as error:
        print(f"\n{error}")
        try:
            num_id = int(error.entidad.split("_")[1])
            actualizar_censo(num_id, "Anulado")
        except Exception:
            pass
        return False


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

    comprobar_entidad_en_tabla("Entidad_Recoleccion", "antes de voto automático")

    while ids_pendientes and índices_libres:
        id_votante = generador.choice(ids_pendientes)
        id_votante_str = f"Votante_{id_votante}"
        index = generador.choice(índices_libres)

        try:
            # Comprobar ID, claves públicas y firma del votante en tabla_claves_publicas.txt antes de votar
            comprobar_entidad_en_tabla(id_votante_str, "antes de votar")

            # 1. El votante transmite su ID a la Entidad de Recolección con Kyber + AES + Dilithium
            id_recibido = int(
                transmitir_mensaje_dilithium(str(id_votante), id_votante_str, "Entidad_Recoleccion")
            )
            print(f"ID del votante autenticado: {id_recibido}")

            # 2. La Entidad de Recolección genera el polinomio e índice y los transmite al votante con Dilithium
            polinomio = generar_polinomio(num_votantes + 1)
            texto_polinomio = formatear_polinomio(polinomio)
            info_polinomio = f"Índice: {index} | Polinomio: {texto_polinomio}"
            transmitir_mensaje_dilithium(info_polinomio, "Entidad_Recoleccion", id_votante_str)
            print(f"Índice asignado en la urna: {index}")
            print(f"Polinomio generado (módulo p={p}): {texto_polinomio}")

            with open("urna.txt", "r", encoding="utf-8") as archivo:
                lineas = archivo.readlines()

            primera_fila = lineas[0]
            numeros_aleatorios = [int(v) for v in primera_fila.split()]

            valores_polinomio = []
            for aleatorio in numeros_aleatorios:
                val = 0
                for grado, coef in enumerate(polinomio):
                    val += coef * (aleatorio ** grado)
                valores_polinomio.append(val % p)

            candidato_auto = generador.choice(conjuntos_codificacion)
            nombre_cand_auto = candidato_auto[0]
            codigo_cand_auto = generador.choice(candidato_auto[1:])
            valor_generado = (valores_polinomio[index] + codigo_cand_auto) % p

            # 3. El votante envía el valor calculado a la Entidad de Recolección con Dilithium
            valor = int(
                transmitir_mensaje_dilithium(str(valor_generado), id_votante_str, "Entidad_Recoleccion")
            )
            print(f"Candidato elegido automáticamente: {nombre_cand_auto} (código {codigo_cand_auto})")
            print(f"Valor generado y transmitido para el índice del votante: {valor}\n")

            segunda_fila = lineas[1].strip().split()
            valores_segunda_fila = []
            for elem_hex in segunda_fila:
                elem_bytes = bytes.fromhex(elem_hex)
                valores_segunda_fila.append(int(decoder(elem_bytes, clave_recoleccion)))

            nueva_segunda_fila_hex = []
            for i in range(len(numeros_aleatorios)):
                suma = (valores_polinomio[i] + valores_segunda_fila[i]) % p
                cifrado_bytes = encoder(str(suma), clave_recoleccion)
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

            actualizar_censo(id_votante, "Si")
            ids_pendientes.remove(id_votante)
            índices_libres.remove(index)

        except ErrorCertificadoVotante as error:
            print(f"\n{error}\n")
            actualizar_censo(id_votante, "Anulado")
            ids_pendientes.remove(id_votante)
            # No se consume el índice de la urna ni se añade fila a urna.txt

    índices_restantes = índices_libres


def generar_polinomio(grado: int) -> list[int]:
    if grado < 0:
        raise ValueError("El grado debe ser mayor o igual que 0")

    coeficientes = [generador.randrange(p) for _ in range(grado)]
    coeficientes.append(generador.randrange(1, p))
    return coeficientes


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
        f.write(f"{hora} | AES (Urna - generada por SKGA y dividida con Shamir 3/4): {clave_bytes.hex()} \n")


def guardar_clave_secundaria(clave_bytes: bytes, comunicacion: str = ""):
    with open("claves.txt", "a", encoding="utf-8") as f:
        hora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        info_extra = f" ({comunicacion})" if comunicacion else ""
        f.write(f"\t{hora} | Clave secundaria AES encapsulada con Kyber{info_extra}: {clave_bytes.hex()} \n")


# =====================================================================
# ENTIDADES ELECTORALES: SKGA, RECOLECCIÓN, SKRA Y RECUENTO
# =====================================================================
class alg_skga:
    """
    Entidad SKGA:
    - Genera la clave simétrica AES de la urna.
    - La particiona mediante Shamir Secret Sharing desde cero (umbral 3 de 4).
    - Reparte cada partición a los 4 miembros de la Junta Electoral usando comunicación firmada Dilithium.
    - Envía la clave de la urna a la Entidad de Recolección usando comunicación firmada Dilithium.
    """
    def __init__(self, junta: JuntaElectoral | None = None):
        self.id_entidad = "SKGA"
        self.junta = junta if junta is not None else junta_electoral

    def iniciar_urnas(self) -> bool:
        global clave_recoleccion
        if num_votantes <= 0:
            raise ValueError("Debe iniciar el censo antes de inicializar la urna.")

        # Comprobar certificados de Administrador, SKGA y Entidad_Recoleccion antes de iniciar SKGA
        comprobar_entidad_en_tabla("SKGA", "antes de generar y dividir clave de urna")
        comprobar_entidad_en_tabla("Entidad_Recoleccion", "antes de recibir clave de urna")

        # 1. Generar la clave simétrica AES de la urna (16 bytes)
        clave_urna = self.crear_clave()

        # 2. Particionar la clave con Shamir desde cero (3/4)
        particiones = ShamirSecretSharing.dividir_secreto(
            clave_urna, umbral=UMBRAL_JUNTA, num_partes=NUM_MIEMBROS_JUNTA
        )
        print(f"\n[SKGA] Clave simétrica de la urna generada y dividida con Shamir ({UMBRAL_JUNTA}/{NUM_MIEMBROS_JUNTA}).")

        # 3. Enviar cada partición a su miembro de la Junta Electoral usando Dilithium + Kyber + AES
        miembros_validos_recibidos = 0
        for num_miembro, (x, y) in enumerate(particiones, start=1):
            miembro = self.junta.obtener_miembro(num_miembro)
            payload_particion = json.dumps({"x": x, "y": str(y)})
            try:
                recibido = transmitir_mensaje_dilithium(
                    payload_particion, self.id_entidad, miembro.id_entidad
                )
                datos = json.loads(recibido)
                miembro.guardar_particion(int(datos["x"]), int(datos["y"]))
                miembros_validos_recibidos += 1
                print(f"[SKGA] Partición x={x} entregada y guardada por {miembro.id_entidad}.")
            except ErrorCertificadoJunta as error_junta:
                print(f"\n{error_junta}")
                print(f"[SKGA] No se entrega partición válida a {miembro.id_entidad}.")

        if miembros_validos_recibidos < UMBRAL_JUNTA:
            raise ErrorSeguridadCritico(
                "Junta_Electoral",
                f"[ALERTA CRÍTICA DE SEGURIDAD] Solo {miembros_validos_recibidos} miembros válidos de la Junta "
                f"pudieron recibir su partición (se requieren {UMBRAL_JUNTA}). Proceso detenido."
            )

        # 4. Transmitir clave de urna a Entidad_Recoleccion con firma Dilithium para actualizar urna durante votos
        clave_hex_recibida = transmitir_mensaje_dilithium(
            clave_urna.hex(), self.id_entidad, "Entidad_Recoleccion"
        )
        clave_recoleccion = bytes.fromhex(clave_hex_recibida)

        # 5. Inicializar urna.txt con la clave generada y destruir la copia local de SKGA
        iniciar_urna(clave_urna)
        del clave_urna
        return True

    @staticmethod
    def crear_clave() -> bytes:
        return get_random_bytes(16)


class alg_recoleccion:
    def __init__(self):
        self.id_entidad = "Entidad_Recoleccion"

    def presentar_menu(self):
        global índices_restantes
        comprobar_entidad_en_tabla("Entidad_Recoleccion", "al iniciar algoritmo de recolección")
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
            opcion_voto = input("Seleccione una opción: ").strip()

            if opcion_voto == "1":
                exito = self.realizar_voto_manual()
                if exito:
                    print("Proceso de voto manual terminado correctamente.")
                else:
                    print("El voto manual no fue contabilizado por error de verificación.")
            elif opcion_voto == "2":
                self.realizar_voto_automatico()
                print("Proceso de voto automático terminado correctamente.")
            elif opcion_voto == "3":
                break
            else:
                print("Opción de voto no válida. Por favor, seleccione 1, 2 o 3.")

        if not obtener_votantes_pendientes():
            print("\nTodos los votantes han finalizado el proceso de votación.")
            print("Puede proceder a la opción de SKRA y recuento de votos.")

    def realizar_voto_manual(self) -> bool:
        return realizar_voto_manual()

    def realizar_voto_automatico(self):
        realizar_voto_automatico()


class alg_skra:
    """
    Entidad SKRA (Secret Key Reconstruction Algorithm):
    - Al finalizar las votaciones, pide por consola los miembros de la Junta Electoral
      que aportan su partición de la clave de urna (mínimo 3 de 4).
    - Si participan menos de 3 miembros, muestra error y repite la petición.
    - Recibe las particiones vía comunicación firmada Dilithium, reconstruye la clave
      mediante interpolación de Lagrange (Shamir desde cero) y se la envía a Entidad_Recuento.
    """
    def __init__(self, junta: JuntaElectoral | None = None):
        self.id_entidad = "SKRA"
        self.junta = junta if junta is not None else junta_electoral

    def _comprobar_quorum_certificados_junta(self):
        defectuosos = contar_miembros_junta_defectuosos()
        if len(defectuosos) > (NUM_MIEMBROS_JUNTA - UMBRAL_JUNTA):
            raise ErrorSeguridadCritico(
                "Junta_Electoral",
                f"[ALERTA CRÍTICA DE SEGURIDAD] {len(defectuosos)} miembros de la Junta Electoral "
                f"tienen certificados defectuosos ({', '.join(defectuosos)}). "
                f"No es posible alcanzar el quórum {UMBRAL_JUNTA}/{NUM_MIEMBROS_JUNTA}. "
                "Proceso electoral detenido repentinamente."
            )

    def recuperar_y_enviar_clave(self) -> bytes:
        # Verificar primero que Administrador, SKRA, Entidad_Recuento y quórum de la Junta son íntegros en el TXT
        comprobar_entidad_en_tabla("SKRA", "al iniciar SKRA")
        comprobar_entidad_en_tabla("Entidad_Recuento", "antes de enviar clave desde SKRA")
        self._comprobar_quorum_certificados_junta()

        print(f"\n--- Algoritmo SKRA: Recuperación de la clave de urna (acuerdo mínimo {UMBRAL_JUNTA}/{NUM_MIEMBROS_JUNTA}) ---")

        while True:
            entrada = input(
                "Ingrese miembros de la junta que ingresan su partición (ej: 2, 1, 4): "
            ).strip()

            tokens = [t.strip() for t in entrada.replace(";", ",").replace(" ", ",").split(",") if t.strip()]
            miembros_seleccionados: list[int] = []
            formato_valido = True

            for token in tokens:
                try:
                    num = int(token)
                except ValueError:
                    print(f"Error: '{token}' no es un número válido de miembro de la junta (1-{NUM_MIEMBROS_JUNTA}).")
                    formato_valido = False
                    break
                if not (1 <= num <= NUM_MIEMBROS_JUNTA):
                    print(f"Error: El miembro {num} no existe. Introduzca números entre 1 y {NUM_MIEMBROS_JUNTA}.")
                    formato_valido = False
                    break
                if num not in miembros_seleccionados:
                    miembros_seleccionados.append(num)

            if not formato_valido:
                continue

            if len(miembros_seleccionados) < UMBRAL_JUNTA:
                print(
                    f"Error: No participan suficientes miembros de la Junta Electoral "
                    f"(ingresados: {len(miembros_seleccionados)}, mínimo requerido: {UMBRAL_JUNTA}). "
                    "Por favor, repita el proceso."
                )
                continue

            # Recibir las particiones por comunicación firmada Dilithium desde cada miembro elegido
            self._comprobar_quorum_certificados_junta()
            particiones_validas: list[tuple[int, int]] = []

            for num in miembros_seleccionados:
                miembro = self.junta.obtener_miembro(num)
                try:
                    particion = miembro.enviar_particion_a_skra()
                    particiones_validas.append(particion)
                    print(f"[SKRA] Partición recibida correctamente de {miembro.id_entidad} (x={particion[0]}).")
                except ErrorCertificadoJunta as error_junta:
                    print(f"\n{error_junta}")
                except ValueError as error_particion:
                    print(f"Error con {miembro.id_entidad}: {error_particion}")

            if len(particiones_validas) < UMBRAL_JUNTA:
                print(
                    f"Error: Solo se recibieron {len(particiones_validas)} particiones válidas "
                    f"(se necesitan mínimo {UMBRAL_JUNTA}). Repita la selección de miembros."
                )
                continue

            # Reconstruir la clave simétrica mediante Shamir (interpolación de Lagrange desde cero)
            try:
                clave_reconstruida = ShamirSecretSharing.reconstruir_secreto(particiones_validas, longitud_bytes=16)
            except (ValueError, OverflowError) as error_shamir:
                print(f"Error al reconstruir la clave con Shamir: {error_shamir}. Inténtelo de nuevo.")
                continue

            print(f"\n[SKRA] Clave simétrica de la urna reconstruida exitosamente ({len(particiones_validas)}/{NUM_MIEMBROS_JUNTA} particiones).")

            # Enviar la clave reconstruida desde SKRA a Entidad_Recuento mediante Dilithium + Kyber + AES
            clave_recibida_hex = transmitir_mensaje_dilithium(
                clave_reconstruida.hex(), "SKRA", "Entidad_Recuento"
            )
            print("[SKRA] Clave reconstruida transmitida y verificada en Entidad_Recuento.")
            return bytes.fromhex(clave_recibida_hex)


class alg_recuento:
    def __init__(self):
        self.id_entidad = "Entidad_Recuento"

    def realizar_recuento(self, clave_urna: bytes) -> list[int]:
        comprobar_entidad_en_tabla("Entidad_Recuento", "antes de realizar el recuento")
        if not clave_urna:
            raise ValueError("La Entidad de Recuento no dispone de la clave reconstruida por SKRA.")

        with open("urna.txt", "r", encoding="utf-8") as archivo:
            lineas = [linea.split() for linea in archivo if linea.strip()]

        if len(lineas) < 2:
            raise ValueError("El archivo urna.txt debe contener al menos dos líneas.")

        segunda_fila_hex = lineas[1]
        valores_segunda_linea = [
            int(decoder(bytes.fromhex(item), clave_urna)) for item in segunda_fila_hex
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

        ruta_recuento = CARPETA_BASE_PROYECTO / "Documentos" / "recuento.txt"
        ruta_recuento.parent.mkdir(parents=True, exist_ok=True)
        with open(ruta_recuento, "w", encoding="utf-8") as archivo:
            archivo.write("Recuento de votos por columna:\n")
            archivo.write("\t".join(map(str, recuento)) + "\n")

        self.contar_votos()
        return recuento

    def contar_votos(self) -> dict[str, int]:
        ruta_recuento = CARPETA_BASE_PROYECTO / "Documentos" / "recuento.txt"
        ruta_codificaciones = CARPETA_BASE_PROYECTO / "conjuntos_codificacion.txt"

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
        votos_no_emitidos = 0

        for valor_voto in votos_por_columna:
            if valor_voto == 0:
                votos_no_emitidos += 1
                continue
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
        if votos_no_emitidos > 0:
            print(f"Votos no emitidos / anulados por firma inválida: {votos_no_emitidos}")

        total_validos = sum(votos_por_candidato.values())
        if total_validos == 0:
            print("No se registraron votos válidos.")
            return votos_por_candidato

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


# =====================================================================
# MENÚ PRINCIPAL
# =====================================================================
def main():
    censo_iniciado = False
    urna_iniciada = False
    codificacion_iniciada = False

    print(f"Sistema inicializado con primo aleatorio p = {p}")

    # Cargar automáticamente los certificados de la última sesión si existen
    lista_inicial = obtener_lista_votantes_archivo()
    if administrador_ca.cargar_pki_existente(len(lista_inicial)):
        print("[PKI] Certificados y claves de la última sesión cargados correctamente.")
        print("      (Si no pulsa la opción 1, se conservarán y reutilizarán estas claves).")
    else:
        print("[PKI] No se encontraron certificados previos compatibles. Puede pulsar la opción 1 para generarlos.")

    try:
        while True:
            print(f"\nMenú de votación AES + Kyber + Dilithium + Shamir (Primo actual p = {p})")
            print("1. Iniciar / Volver a generar todas las claves y certificados (actualiza JSON y TXT)")
            print("2. Iniciar censo electoral")
            print("3. Iniciar algoritmo SKGA (Urna + Shamir 3/4 + Junta Electoral)")
            print("4. Iniciar conjuntos de codificación")
            print("5. Iniciar algoritmo de recolección y proceso de voto")
            print("6. Iniciar SKRA (recuperación 3/4) y algoritmo de recuento de votos")
            print("7. Desencriptar mensaje")
            print("8. Salir")
            opcion = input("Seleccione una opción: ").strip()

            if opcion == "1":
                urna_iniciada = False
                codificacion_iniciada = False
                print("Generando de nuevo todas las claves (Kyber + Dilithium) y certificados firmados...")
                iniciar_certificados()
                print(f"Todas las claves y certificados han sido regenerados y actualizados en {ARCHIVO_TABLA_CLAVES_TXT.name} y Claves_Participantes/.")

            elif opcion == "2":
                urna_iniciada = False
                codificacion_iniciada = False
                print("Iniciando censo electoral...")
                iniciar_censo()
                print("Censo electoral iniciado correctamente.")
                censo_iniciado = True

            elif opcion == "3":
                if not censo_iniciado:
                    print("Primero debe iniciar el censo electoral (opción 2).")
                else:
                    print("Iniciando algoritmo SKGA...")
                    algoritmo_skga = alg_skga(junta_electoral)
                    algoritmo_skga.iniciar_urnas()
                    print("Algoritmo SKGA iniciado correctamente.")
                    urna_iniciada = True

            elif opcion == "4":
                if not urna_iniciada:
                    print("Primero debe iniciar la urna con SKGA (opción 3).")
                else:
                    iniciar_conjuntos_codificacion()
                    print("Conjuntos de codificación iniciados correctamente.")
                    codificacion_iniciada = True

            elif opcion == "5":
                if not urna_iniciada:
                    print("Primero debe iniciar la urna con SKGA (opción 3).")
                elif not codificacion_iniciada:
                    print("Primero debe iniciar los conjuntos de codificación (opción 4).")
                elif not obtener_votantes_pendientes():
                    print("No quedan votantes pendientes.")
                else:
                    algoritmo_recoleccion = alg_recoleccion()
                    algoritmo_recoleccion.presentar_menu()

            elif opcion == "6":
                if not urna_iniciada:
                    print("Primero debe iniciar la urna con SKGA (opción 3).")
                elif not codificacion_iniciada:
                    print("Primero debe iniciar los conjuntos de codificación (opción 4).")
                else:
                    algoritmo_skra = alg_skra(junta_electoral)
                    clave_reconstruida = algoritmo_skra.recuperar_y_enviar_clave()
                    print("Iniciando algoritmo de recuento de votos...")
                    algoritmo_recuento = alg_recuento()
                    algoritmo_recuento.realizar_recuento(clave_reconstruida)
                    print("Recuento guardado correctamente en Documentos/recuento.txt.")

            elif opcion == "7":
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

            elif opcion == "8":
                print("Saliendo del programa.")
                break

            else:
                print("Opción no válida. Por favor, seleccione una opción del 1 al 8.")

    except ErrorSeguridadCritico as error_critico:
        print("\n" + "=" * 75)
        print(error_critico)
        print("=" * 75)
        print("Ejecución finalizada por seguridad.")


if __name__ == "__main__":
    main()
