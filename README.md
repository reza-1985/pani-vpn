<p align="center"><img src="app/assets/logo.png" width="128" alt="Pani VPN"></p>

<h1 align="center">Pani VPN</h1>

<p align="center"><strong>پانی اتصالی امن به دنیای آزاد</strong></p>

<p align="center">
  Pani VPN is a fast, secure, and cross-platform VPN client designed for reliable and private access to the open internet.
</p>

---

<div dir="rtl">

## داستان Pani VPN

پشت نام **Pani VPN** یک داستان کوچک و واقعی است: **پانی**، سگ کوچک، پشمالو و بامزه صاحب این پروژه است که معمولاً از روی مبلِ خانه نگهبانی می‌دهد! هرچند پانی جثه کوچک و ظاهر پشمالویی دارد، اما وقتی پای اینترنت آزاد وسط باشد، مثل یک نگهبان سریع، وفادار و بدون تبلیغات راه را باز می‌کند و تنها با یک لمس شما را به دنیای آزاد وصل می‌کند.

### ویژگی‌های کلیدی
- پشتیبانی کامل از **اندروید (Android)**، **ویندوز (Windows)**، **مک (macOS)** و **روترهای OpenWrt**
- پشتیبانی از پروتکل‌های HTTP/3، HTTP/1.1، HTTP/2 و **Cloudflare WARP (H3 + STUN)** برای اتصال سریع و پایدار
- مدیریت و جداسازی ترافیک (Split Tunneling) برای اپلیکیشن‌ها و وب‌سایت‌ها
- دور زدن محدودیت‌ها با TLS Fragmentation و پروکسی SOCKS5 داخلی
- پشتیبانی از DNS رمزگذاری‌شده (DNS over HTTPS) برای حفظ حریم خصوصی
- رابط کاربری ساده، سبک و بدون تبلیغات

### نصب مستقل روی روتر OpenWrt
نسخه سبک و مستقل **Pani VPN** برای روترهای **OpenWrt** (بدون نیاز به PassWall یا ابزارهای جانبی) با داشبورد وب و صفحه اختصاصی در **LuCI (`Services -> Pani VPN`)** ارائه می‌شود:
- **معماری‌های پشتیبانی‌شده:** `armv7` (مثل Google WiFi و `arm_cortex-a7`)، `arm64` (`aarch64`) و `x86_64` (نیازمند حداقل ۳۰ مگابایت فضای خالی و بسته `kmod-tun`)
- **نصب با یک دستور در SSH روتر:**

</div>

```sh
wget -qO- https://raw.githubusercontent.com/reza-1985/pani-vpn/main/scripts/openwrt/install.sh | sh
```

<div dir="rtl">

- پس از نصب، از منوی **Services -> Pani VPN** در **LuCI** می‌توانید هسته را روشن/خاموش کنید، حالت **LAN TUN** را فعال کنید، داشبورد کامل را ببینید و با یک کلیک آپدیت بگیرید.

### سرور رله (Relay)
در صورت مسدود بودن Mozilla یا دریافت خطای `HTTP 451: unavailable_in_region`، می‌توانید از سرور رله شخصی (Cloudflare Worker یا PHP) استفاده کنید.
- مسیر تنظیم در برنامه: `Settings -> If Mozilla is blocked -> Relay server`
- برای راهنمای راه‌اندازی، [مستندات سرور رله](docs/relay/README.md) را مطالعه کنید.
</div>

---

## Credits & License

**Pani VPN** is a customized version based on the open-source project [`armanlife/arman-vpn-client`](https://github.com/armanlife/arman-vpn-client), licensed under the **GNU General Public License v3.0 (GPL-3.0)**.

This is an independent, unofficial project and has no affiliation with Mozilla.
