from PIL import Image
import os

def encode_image(image_path, secret_text):
    image = Image.open(image_path).convert("RGB")

    base, _ = os.path.splitext(image_path)
    output_path = base + "_encoded.png"   

    pixels = image.load()
    width, height = image.size

    secret_text += "#####"
    binary = ''.join(format(ord(c), '08b') for c in secret_text)
    data_index = 0

    for y in range(height):
        for x in range(width):
            if data_index < len(binary):
                r, g, b = pixels[x, y]
                r = (r & ~1) | int(binary[data_index])
                pixels[x, y] = (r, g, b)
                data_index += 1

    image.save(output_path, format="PNG")
    return output_path


def decode_image(image_path):
    image = Image.open(image_path)
    pixels = image.load()
    width, height = image.size

    binary = ""
    for y in range(height):
        for x in range(width):
            r, g, b = pixels[x, y]
            binary += str(r & 1)

    chars = [binary[i:i+8] for i in range(0, len(binary), 8)]
    message = ""

    for c in chars:
        message += chr(int(c, 2))
        if message.endswith("#####"):
            return message.replace("#####", "")

    return "No hidden message found"
