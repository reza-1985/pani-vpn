from PIL import Image, ImageFilter

img = Image.open("app/assets/logo.png").convert("RGBA")
w, h = img.size
px = img.load()
bg = (24, 28, 48, 255)

mask = Image.new("L", (w, h), 0)
mpx = mask.load()

for y in range(h):
    for x in range(w):
        r, g, b, a = px[x, y]
        # Target only the blue-purple crescent on the right / bottom-right half
        if x > w * 0.42 and y > h * 0.16 and a > 0:
            if b > r + 14 and b > g + 10 and (b > 75 or (r < 140 and b > 65)):
                mpx[x, y] = 255

mask = mask.filter(ImageFilter.GaussianBlur(radius=1.2))
mpx = mask.load()
for y in range(h):
    for x in range(w):
        alpha = mpx[x, y] / 255.0
        if alpha > 0:
            r, g, b, a = px[x, y]
            nr = int(r * (1 - alpha) + bg[0] * alpha)
            ng = int(g * (1 - alpha) + bg[1] * alpha)
            nb = int(b * (1 - alpha) + bg[2] * alpha)
            px[x, y] = (nr, ng, nb, a)

img.save("app/assets/orb_face.png", "PNG")
