"""
公众号封面 - 端口扫描检测器
尺寸 900x383
风格：明亮渐变 + 蓝色系 + 几何装饰
"""
from PIL import Image, ImageDraw, ImageFont
import math

# 字体
FONT_BOLD = "/System/Library/Fonts/Hiragino Sans GB.ttc"
FONT_REG = "/System/Library/Fonts/Hiragino Sans GB.ttc"

W, H = 900, 383
img = Image.new("RGB", (W, H), (255, 255, 255))
draw = ImageDraw.Draw(img)

# === 背景：白→浅蓝渐变 ===
for y in range(H):
    t = y / H
    r = int(250 - t * 8)
    g = int(252 - t * 4)
    b = int(255 - t * 0)
    draw.line([(0, y), (W, y)], fill=(r, g, b))

# === 左侧蓝色强调条 ===
draw.rectangle([0, 0, 8, H], fill=(60, 130, 255))

# === 顶部装饰线 ===
draw.line([(40, 30), (W - 40, 30)], fill=(200, 220, 255), width=2)
# 底部装饰线
draw.line([(40, H - 30), (W - 40, H - 30)], fill=(200, 220, 255), width=2)

# === 右下角几何装饰：扫描雷达圈 ===
cx, cy = W - 110, H - 110
for r in [40, 65, 90]:
    draw.ellipse([cx - r, cy - r, cx + r, cy + r], outline=(180, 210, 255), width=2)
# 中心点
draw.ellipse([cx - 6, cy - 6, cx + 6, cy + 6], fill=(60, 130, 255))
# 扫描线
for angle in range(0, 360, 30):
    rad = math.radians(angle)
    x2 = cx + int(90 * math.cos(rad))
    y2 = cy + int(90 * math.sin(rad))
    draw.line([(cx, cy), (x2, y2)], fill=(220, 235, 255), width=1)

# === 几个"被扫到的端口"小方块（散布在左侧）===
ports_positions = [
    (60, 80, 14, (255, 180, 100)),   # 开放
    (110, 130, 14, (200, 200, 200)), # 关闭
    (80, 200, 14, (200, 200, 200)),
    (150, 240, 14, (255, 180, 100)),
    (50, 290, 14, (200, 200, 200)),
]
for x, y, d, color in ports_positions:
    draw.ellipse([x - d, y - d, x + d, y + d], fill=color, outline=(100, 100, 100), width=1)
    # 标签
    try:
        f = ImageFont.truetype(FONT_REG, 11, index=0)
        draw.text((x + d + 4, y - 6), "port", fill=(120, 120, 120), font=f)
    except Exception:
        pass

# === 标题 ===
title_main = "我用 Python 写了个"
title_main2 = '"看门狗"'
title_sub = "专门盯着谁在扫我的端口"

try:
    f_xl = ImageFont.truetype(FONT_BOLD, 38, index=0)
    f_lg = ImageFont.truetype(FONT_BOLD, 44, index=0)
    f_md = ImageFont.truetype(FONT_BOLD, 22, index=0)
    f_sm = ImageFont.truetype(FONT_REG, 14, index=0)
except Exception as e:
    print(f"font error: {e}")
    raise

# 副标题（标签）
draw.text((240, 65), "PORT SCAN DETECTOR", fill=(80, 140, 255), font=f_sm)
draw.line([(240, 90), (340, 90)], fill=(80, 140, 255), width=2)

# 主标题第一行
draw.text((240, 110), title_main, fill=(30, 35, 45), font=f_xl)
# 主标题第二行（强调"看门狗"）
draw.text((240, 160), title_main2, fill=(60, 130, 255), font=f_lg)
# 副标题
draw.text((240, 220), title_sub, fill=(30, 35, 45), font=f_xl)

# 底部小字
draw.text(
    (240, H - 60),
    "防御 > 攻击 | 1500 行代码看清所有敲门声",
    fill=(100, 120, 150),
    font=f_md,
)

# === 右上角小标签 ===
draw.rectangle([W - 160, 40, W - 40, 75], fill=(60, 130, 255))
try:
    f_tag = ImageFont.truetype(FONT_BOLD, 16, index=0)
    draw.text((W - 145, 48), "网络安全", fill=(255, 255, 255), font=f_tag)
except Exception:
    pass

# 保存
out = "/Users/jiafei/.openclaw/openclaw/weixin-fly-cat/imgs/port-scan-watchdog-cover.png"
img.save(out, "PNG", optimize=True)
print(f"saved: {out}")
print(f"size: {W}x{H}")
