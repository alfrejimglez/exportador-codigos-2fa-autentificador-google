#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Extrae las claves de un QR de exportación de Google Authenticator
(otpauth-migration://) SOLO en local. Sin red, sin enviar nada.

Uso (acepta VARIAS fotos/textos de una vez y los fusiona):
  py -3.13 extraer_claves_ga.py foto1.jpg foto2.jpg foto3.jpg
  py -3.13 extraer_claves_ga.py texto.txt      (con el otpauth-migration:// pegado)
  py -3.13 extraer_claves_ga.py                (te pide la ruta o el texto)

Google Authenticator mete máximo 10 cuentas por QR: si tienes más,
exporta TODOS los QR que te enseñe (QR 1 de N, 2 de N...), haz foto
a cada uno y pásalas todas juntas. También vale arrastrar varias
fotos encima del .bat.

Salida: claves.txt junto a este script (nombre + clave base32 por cuenta).
Las claves NO se imprimen en consola. Borra claves.txt al terminar.
"""
import base64
import os
import sys
import urllib.parse

AQUI = os.path.dirname(os.path.abspath(__file__))
SALIDA = os.path.join(AQUI, "claves.txt")


# ---------- protobuf a mano (solo lo que usa otpauth-migration) ----------
def leer_varint(datos, i):
    resultado = 0
    desplazamiento = 0
    while True:
        b = datos[i]
        i += 1
        resultado |= (b & 0x7F) << desplazamiento
        if not (b & 0x80):
            return resultado, i
        desplazamiento += 7


def campos(datos):
    """Devuelve lista de (numero_campo, tipo_wire, valor)."""
    i = 0
    salida = []
    while i < len(datos):
        etiqueta, i = leer_varint(datos, i)
        numero, wire = etiqueta >> 3, etiqueta & 0x07
        if wire == 0:  # varint
            valor, i = leer_varint(datos, i)
        elif wire == 2:  # bytes / string / mensaje
            largo, i = leer_varint(datos, i)
            valor = datos[i:i + largo]
            i += largo
        elif wire == 5:
            valor = datos[i:i + 4]
            i += 4
        elif wire == 1:
            valor = datos[i:i + 8]
            i += 8
        else:
            raise ValueError("Tipo wire protobuf no soportado: %d" % wire)
        salida.append((numero, wire, valor))
    return salida


def parsear_cuenta(datos):
    # OtpParameters: 1=secret(bytes) 2=name 3=issuer 4=algorithm 5=digits 6=type
    cuenta = {"secret": b"", "name": "", "issuer": "", "digits": 6, "type": 2}
    for numero, wire, valor in campos(datos):
        if numero == 1 and wire == 2:
            cuenta["secret"] = valor
        elif numero == 2 and wire == 2:
            cuenta["name"] = valor.decode("utf-8", "replace")
        elif numero == 3 and wire == 2:
            cuenta["issuer"] = valor.decode("utf-8", "replace")
        elif numero == 5 and wire == 0:
            cuenta["digits"] = {1: 6, 2: 8}.get(valor, 6)
        elif numero == 6 and wire == 0:
            cuenta["type"] = valor  # 1=HOTP, 2=TOTP
    return cuenta


def parsear_migracion(texto):
    texto = texto.strip()
    if "data=" not in texto:
        raise ValueError("No parece un otpauth-migration:// (falta data=).")
    data = texto.split("data=", 1)[1].split("&", 1)[0]
    crudo = base64.b64decode(urllib.parse.unquote(data))
    cuentas = []
    lote = {"batch_size": None, "batch_index": None, "batch_id": None}
    for numero, wire, valor in campos(crudo):
        if numero == 1 and wire == 2:  # otp_parameters repetido
            cuentas.append(parsear_cuenta(valor))
        elif numero == 3 and wire == 0:  # batch_size: total de QR del lote
            lote["batch_size"] = valor
        elif numero == 4 and wire == 0:  # batch_index: este QR (desde 0)
            lote["batch_index"] = valor
        elif numero == 5 and wire == 0:  # batch_id
            lote["batch_id"] = valor
    if not cuentas:
        raise ValueError("El QR no contiene cuentas.")
    return cuentas, lote


# ---------- lectura del QR desde imagen (local) ----------
def leer_qr_imagen(ruta):
    try:
        import cv2
    except ImportError:
        cv2 = None
    if cv2 is not None:
        img = cv2.imread(ruta)
        if img is None:
            raise ValueError("No pude abrir la imagen: " + ruta)
        detector = cv2.QRCodeDetector()
        for candidata in (img, cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)):
            texto, _puntos, _ = detector.detectAndDecode(candidata)
            if texto:
                return texto
            ok, textos, _p, _s = detector.detectAndDecodeMulti(candidata)
            if ok:
                for t in textos:
                    if t:
                        return t
        # Reintento ampliando la imagen (ayuda con fotos pequeñas)
        grande = cv2.resize(img, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
        texto, _p, _s = detector.detectAndDecode(grande)
        if texto:
            return texto
        raise ValueError(
            "No se pudo leer el QR de la foto. Hazla más nítida, de frente, "
            "con brillo al máximo y exportando pocas cuentas (QR menos denso)."
        )
    try:
        from PIL import Image
        from pyzbar.pyzbar import decode as zbar_decode
    except ImportError:
        raise SystemExit(
            "Falta la librería para leer QR. Instálala con:\n"
            "  py -3.14 -m pip install opencv-python-headless\n"
            "y vuelve a ejecutar el script."
        )
    resultados = zbar_decode(Image.open(ruta))
    if not resultados:
        raise ValueError("No se pudo leer el QR de la foto.")
    return resultados[0].data.decode("utf-8", "replace")


def texto_de_entrada(entrada):
    entrada = entrada.strip().strip('"')
    if entrada.startswith("otpauth-migration://"):
        return [entrada]
    if not os.path.isfile(entrada):
        raise SystemExit("No existe ese archivo: " + entrada)
    if entrada.lower().endswith((".txt", ".text")):
        with open(entrada, "r", encoding="utf-8", errors="replace") as f:
            contenido = f.read()
        textos = []
        resto = contenido
        while True:
            inicio = resto.find("otpauth-migration://")
            if inicio == -1:
                break
            textos.append(resto[inicio:].split()[0])
            resto = resto[inicio + 10:]
        if not textos:
            raise SystemExit("En ese txt no hay ningún otpauth-migration://")
        return textos
    return [leer_qr_imagen(entrada)]


def obtener_textos():
    if len(sys.argv) > 1:
        entradas = sys.argv[1:]
    else:
        print("Arrastra aquí las fotos de los QR (o un .txt) y pulsa Enter,")
        linea = input("o pega directamente el texto otpauth-migration:// : ").strip()
        entradas = [linea] if linea.startswith("otpauth-migration://") else linea.split()
    textos = []
    for entrada in entradas:
        textos.extend(texto_de_entrada(entrada))
    return textos


def main():
    textos = obtener_textos()
    cuentas = []
    vistas = set()
    indices = set()
    total_lote = None
    for texto in textos:
        lote_cuentas, lote = parsear_migracion(texto)
        if lote["batch_size"]:
            total_lote = lote["batch_size"]
            if lote["batch_index"] is not None:
                indices.add(lote["batch_index"])
                print("QR %d de %d: %d cuenta(s)." % (
                    lote["batch_index"] + 1, lote["batch_size"], len(lote_cuentas)))
            else:
                print("QR de un lote de %d: %d cuenta(s)." % (
                    lote["batch_size"], len(lote_cuentas)))
        else:
            print("QR suelto: %d cuenta(s)." % len(lote_cuentas))
        for c in lote_cuentas:
            clave_dedupe = (c["name"], c["issuer"], c["secret"])
            if clave_dedupe in vistas:
                continue
            vistas.add(clave_dedupe)
            cuentas.append(c)
    if total_lote and len(indices) < total_lote:
        faltan = [str(i + 1) for i in range(total_lote) if i not in indices]
        print("OJO: faltan QR del lote: " + ", ".join(faltan) +
              " de %d. Exporta de nuevo y pasa TODAS las fotos juntas." % total_lote)
    lineas = [
        "CLAVES DE GOOGLE AUTHENTICATOR - SOLO PARA TI",
        "Pega cada clave en Zepp > Autenticador > Ajustes y BORRA este archivo.",
        "Nunca compartas este txt ni la foto del QR: quien lo tenga genera tus códigos.",
        "",
    ]
    for c in cuentas:
        nombre = c["name"] or "(sin nombre)"
        if c["issuer"] and c["issuer"].lower() not in nombre.lower():
            nombre = "%s (%s)" % (c["issuer"], nombre)
        clave = base64.b32encode(c["secret"]).decode("ascii").rstrip("=")
        aviso = "" if c["type"] == 2 else "  [OJO: HOTP, la app del reloj es TOTP]"
        if c["digits"] != 6:
            aviso += "  [OJO: %d dígitos, la app usa 6]" % c["digits"]
        lineas.append(nombre + aviso)
        lineas.append(clave)
        lineas.append("")
    with open(SALIDA, "w", encoding="utf-8") as f:
        f.write("\n".join(lineas))
    # En consola solo el número de cuentas, nunca las claves.
    print("Listo: %d cuenta(s) extraída(s) en:" % len(cuentas))
    print("  " + SALIDA)
    print("Pega las claves en Zepp y después BORRA claves.txt y la foto del QR.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, IndexError) as e:
        raise SystemExit("Error: %s" % e)
