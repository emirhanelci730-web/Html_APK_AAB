// APK Builder Studio - Cloudflare Worker
// Girissiz surum: cihaz kimligi (X-Device-Id) ile tek seferlik 5 ucretsiz APK hakki
// AAB indirme ucretsiz pakette kapali. IP ve genel gunluk limit kotuye kullanim icin.

const FREE_CREDITS = 5; // cihaz basina tek seferlik ucretsiz APK hakki
const PER_IP_DAILY = 30;
const GLOBAL_DAILY = 200;
const TTL = 3600;
const FREE_GLOBAL_DAILY = 80; // tum ucretsiz kullanicilar icin gunluk toplam derleme (premium'u etkilemez)
const PREMIUM_DAILY = 10; // premium abone icin gunluk derleme siniri
const MAX_SUB_DEVICES = 3; // bir abonelik ayni anda en fazla bu kadar cihazda gecerli
const RL_TTL = 90000;

const STAGES = ['getfile', 'cap', 'settings', 'keys', 'gradle', 'sign', 'send'];
const PNG_SIG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

const FILE_TYPES = {
  apk: 'application/vnd.android.package-archive',
  aab: 'application/octet-stream',
  keystore: 'application/octet-stream',
  keyinfo: 'text/plain; charset=utf-8',
};

const FILE_NAMES = {
  apk: 'app-release.apk',
  aab: 'app-release.aab',
  keystore: 'upload-keystore.jks',
  keyinfo: 'anahtar-bilgisi.txt',
};

const PLUGIN_WHITELIST = new Set(['admob', 'billing', 'keepawake', 'share', 'haptics', 'localnotif', 'app', 'filesystem', 'device']);

const PERMISSION_WHITELIST = new Set([
  'INTERNET', 'ACCESS_NETWORK_STATE', 'CAMERA', 'ACCESS_FINE_LOCATION',
  'ACCESS_COARSE_LOCATION', 'RECORD_AUDIO', 'POST_NOTIFICATIONS',
  'VIBRATE', 'READ_MEDIA_IMAGES', 'READ_MEDIA_VIDEO',
]);

// ---------- Gizlilik politikasi uretici (sunucu tarafinda, sabit sablon) ----------
function escHtml(v) {
  return String(v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

const POLICY_TEXT = {
  tr: {
    title: 'Gizlilik Politikası', updated: 'Son güncelleme',
    intro: (a, d) => a + ' ("Uygulama"), ' + d + ' tarafından sunulmaktadır. Bu politika, Uygulama\'yı kullanırken bilgilerinizin nasıl ele alındığını açıklar. Uygulamayı kullanarak bu politikayı kabul etmiş olursunuz.',
    hData: 'Toplanan Bilgiler',
    dataNone: 'Uygulama; adınız, e-posta adresiniz veya konumunuz gibi kişisel verilerinizi toplamaz ve sunucularımıza göndermez. Ayarlar ve ilerleme gibi uygulama içi veriler yalnızca cihazınızda saklanır.',
    dataAcc: 'Uygulama; hesap oluşturma, özelliklerin sunulması ve destek amacıyla ad, e-posta adresi ve uygulama içi kullanım verisi gibi bilgileri toplayabilir.',
    dataSrv: 'Uygulama, çalışabilmesi için bazı verileri internet üzerinden sunucularımıza gönderebilir ve orada saklayabilir.',
    hPerm: 'İzinler', permIntro: 'Uygulama aşağıdaki cihaz izinlerini kullanır:',
    perms: {
      ACCESS_NETWORK_STATE: 'Ağ durumu: internet bağlantısının olup olmadığını kontrol etmek için.',
      CAMERA: 'Kamera: uygulama içinde fotoğraf veya video çekmek için.',
      ACCESS_FINE_LOCATION: 'Hassas konum: konuma dayalı özellikleri sunmak için.',
      ACCESS_COARSE_LOCATION: 'Yaklaşık konum: konuma dayalı özellikleri sunmak için.',
      RECORD_AUDIO: 'Mikrofon: ses kaydı gerektiren özellikler için.',
      POST_NOTIFICATIONS: 'Bildirimler: hatırlatma ve bildirim göstermek için.',
      VIBRATE: 'Titreşim: dokunsal geri bildirim vermek için.',
      READ_MEDIA_IMAGES: 'Fotoğraflar: seçtiğiniz görselleri uygulamada kullanmak için.',
      READ_MEDIA_VIDEO: 'Videolar: seçtiğiniz videoları uygulamada kullanmak için.',
    },
    hThird: 'Üçüncü Taraf Hizmetler',
    thirdNone: 'Uygulama, kişisel veri toplayan üçüncü taraf hizmeti kullanmaz.',
    thirdIntro: 'Uygulama aşağıdaki üçüncü taraf hizmetleri kullanır:',
    plugins: {
      admob: 'Google AdMob: reklam göstermek için kullanılır. Google, reklam kimliği ve cihaz bilgileri gibi verileri toplayabilir. Ayrıntılar: https://policies.google.com/privacy',
      billing: 'Google Play Faturalandırma: satın alma ve abonelik ödemeleri Google Play tarafından işlenir. Ödeme bilgilerinize erişmeyiz.',
    },
    hKids: 'Çocukların Gizliliği',
    kids: 'Uygulama 13 yaşın altındaki çocuklara yönelik değildir ve bu yaştaki çocuklardan bilerek kişisel veri toplamaz.',
    hSec: 'Güvenlik ve Saklama',
    sec: 'Bilgilerinizi korumak için makul önlemler alırız; ancak hiçbir yöntemin tamamen güvenli olduğu garanti edilemez. Sunucularda saklanan veriler, hizmet için gerekli olduğu sürece tutulur.',
    hRights: 'Haklarınız',
    rights: 'Verilerinize erişim veya silinmesi için aşağıdaki e-posta adresiyle iletişime geçebilirsiniz.',
    hChange: 'Değişiklikler',
    change: 'Bu politikayı zaman zaman güncelleyebiliriz. Güncel sürüm bu sayfada yayımlanır.',
    hContact: 'İletişim', contact: 'Sorularınız için:',
  },
  en: {
    title: 'Privacy Policy', updated: 'Last updated',
    intro: (a, d) => a + ' (the "App") is provided by ' + d + '. This policy explains how information is handled when you use the App. By using the App you agree to this policy.',
    hData: 'Information We Collect',
    dataNone: 'The App does not collect personal data such as your name, email address or location, and does not send it to our servers. Data such as settings and progress is stored only on your device.',
    dataAcc: 'The App may collect information such as your name, email address and in-app usage data to create accounts, provide features and offer support.',
    dataSrv: 'The App may send some data to our servers over the internet and store it there in order to work.',
    hPerm: 'Permissions', permIntro: 'The App uses the following device permissions:',
    perms: {
      ACCESS_NETWORK_STATE: 'Network state: to check whether an internet connection is available.',
      CAMERA: 'Camera: to take photos or videos inside the App.',
      ACCESS_FINE_LOCATION: 'Precise location: to provide location-based features.',
      ACCESS_COARSE_LOCATION: 'Approximate location: to provide location-based features.',
      RECORD_AUDIO: 'Microphone: for features that require audio recording.',
      POST_NOTIFICATIONS: 'Notifications: to show reminders and notifications.',
      VIBRATE: 'Vibration: to provide haptic feedback.',
      READ_MEDIA_IMAGES: 'Photos: to use images you select inside the App.',
      READ_MEDIA_VIDEO: 'Videos: to use videos you select inside the App.',
    },
    hThird: 'Third-Party Services',
    thirdNone: 'The App does not use third-party services that collect personal data.',
    thirdIntro: 'The App uses the following third-party services:',
    plugins: {
      admob: 'Google AdMob: used to show ads. Google may collect data such as the advertising ID and device information. Details: https://policies.google.com/privacy',
      billing: 'Google Play Billing: purchases and subscriptions are processed by Google Play. We do not have access to your payment details.',
    },
    hKids: "Children's Privacy",
    kids: 'The App is not directed to children under 13 and does not knowingly collect personal data from them.',
    hSec: 'Security and Retention',
    sec: 'We take reasonable measures to protect your information, but no method is completely secure. Data stored on servers is kept as long as needed to provide the service.',
    hRights: 'Your Rights',
    rights: 'To request access to or deletion of your data, contact us at the email address below.',
    hChange: 'Changes',
    change: 'We may update this policy from time to time. The current version is published on this page.',
    hContact: 'Contact', contact: 'For questions:',
  },
};

function buildPolicy(o) {
  const t = POLICY_TEXT[o.lang] || POLICY_TEXT.tr;
  const a = escHtml(o.appName);
  const d = escHtml(o.dev);
  const e = escHtml(o.email);
  const li = (arr) => '<ul>' + arr.map((x) => '<li>' + escHtml(x) + '</li>').join('') + '</ul>';

  let dataHtml = '<p>' + escHtml(o.account || o.server ? (o.account ? t.dataAcc : '') : t.dataNone) + '</p>';
  if (o.server) dataHtml += '<p>' + escHtml(t.dataSrv) + '</p>';
  if (!o.account && o.server) dataHtml = '<p>' + escHtml(t.dataSrv) + '</p>';

  const permList = o.perms.filter((x) => t.perms[x]).map((x) => t.perms[x]);
  const permHtml = permList.length ? '<p>' + escHtml(t.permIntro) + '</p>' + li(permList) : '<p>-</p>';
  const plugList = o.plugins.filter((x) => t.plugins[x]).map((x) => t.plugins[x]);
  const thirdHtml = plugList.length ? '<p>' + escHtml(t.thirdIntro) + '</p>' + li(plugList) : '<p>' + escHtml(t.thirdNone) + '</p>';
  const date = new Date().toISOString().slice(0, 10);

  return '<!DOCTYPE html><html lang="' + (o.lang === 'en' ? 'en' : 'tr') + '"><head><meta charset="UTF-8">' +
    '<meta name="viewport" content="width=device-width, initial-scale=1"><title>' + a + ' - ' + escHtml(t.title) + '</title>' +
    '<style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:760px;margin:0 auto;padding:20px 16px 48px;line-height:1.6;color:#1f2937}h1{font-size:26px}h2{font-size:18px;margin-top:28px}small{color:#6b7280}li{margin:4px 0}</style></head><body>' +
    '<h1>' + a + ' - ' + escHtml(t.title) + '</h1><small>' + escHtml(t.updated) + ': ' + date + '</small>' +
    '<p>' + escHtml(t.intro(o.appName, o.dev)) + '</p>' +
    '<h2>' + escHtml(t.hData) + '</h2>' + dataHtml +
    '<h2>' + escHtml(t.hPerm) + '</h2>' + permHtml +
    '<h2>' + escHtml(t.hThird) + '</h2>' + thirdHtml +
    '<h2>' + escHtml(t.hKids) + '</h2><p>' + escHtml(t.kids) + '</p>' +
    '<h2>' + escHtml(t.hSec) + '</h2><p>' + escHtml(t.sec) + '</p>' +
    '<h2>' + escHtml(t.hRights) + '</h2><p>' + escHtml(t.rights) + '</p>' +
    '<h2>' + escHtml(t.hChange) + '</h2><p>' + escHtml(t.change) + '</p>' +
    '<h2>' + escHtml(t.hContact) + '</h2><p>' + escHtml(t.contact) + ' <a href="mailto:' + e + '">' + e + '</a> (' + d + ')</p>' +
    '</body></html>';
}

// ---------- Google Play abonelik dogrulama ----------
let gTokenCache = { token: '', exp: 0 };

function b64url(buf) {
  let str = '';
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  for (let i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function pemToBuf(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const bin = atob(b64);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u.buffer;
}

async function sha256Hex(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(d), (x) => x.toString(16).padStart(2, '0')).join('');
}

async function getGoogleToken(env) {
  if (gTokenCache.token && Date.now() < gTokenCache.exp) return gTokenCache.token;
  const sa = JSON.parse(env.GOOGLE_SA_JSON);
  const now = Math.floor(Date.now() / 1000);
  const enc = new TextEncoder();
  const head = b64url(enc.encode(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
  const claim = b64url(enc.encode(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/androidpublisher',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600,
  })));
  const key = await crypto.subtle.importKey('pkcs8', pemToBuf(sa.private_key), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(head + '.' + claim));
  const jwt = head + '.' + claim + '.' + b64url(sig);
  const r = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') + '&assertion=' + jwt,
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.access_token) throw new Error('google_token');
  gTokenCache = { token: d.access_token, exp: Date.now() + Math.max(60, (d.expires_in || 3600) - 120) * 1000 };
  return d.access_token;
}

async function verifySubscription(env, purchaseToken) {
  if (!env.GOOGLE_SA_JSON || !env.PLAY_PACKAGE) return { error: 'config' };
  try {
    const access = await getGoogleToken(env);
    const r = await fetch(
      'https://androidpublisher.googleapis.com/androidpublisher/v3/applications/' + encodeURIComponent(env.PLAY_PACKAGE) +
        '/purchases/subscriptionsv2/tokens/' + encodeURIComponent(purchaseToken),
      { headers: { Authorization: 'Bearer ' + access } }
    );
    if (!r.ok) return { error: 'google_' + r.status };
    const d = await r.json();
    const okStates = ['SUBSCRIPTION_STATE_ACTIVE', 'SUBSCRIPTION_STATE_IN_GRACE_PERIOD', 'SUBSCRIPTION_STATE_CANCELED'];
    const products = (env.PLAY_PRODUCT_ID || '').split(',').map((x) => x.trim()).filter(Boolean);
    let expiry = 0;
    for (const li of d.lineItems || []) {
      if (products.length && !products.includes(li.productId)) continue;
      const t = Date.parse(li.expiryTime || '');
      if (t > expiry) expiry = t;
    }
    return { active: okStates.includes(d.subscriptionState) && expiry > Date.now(), expiry };
  } catch {
    return { error: 'network' };
  }
}

// Cihazin gecerli premium aboneligi var mi? {expiry} ya da null
async function getPremium(env, deviceId) {
  const admins = (env.ADMIN_DEVICE_IDS || '').split(',').map((x) => x.trim()).filter(Boolean);
  if (admins.includes(deviceId)) return { expiry: Date.now() + 365 * 86400000, admin: true };
  const raw = await env.FILES.get('sub:' + deviceId);
  if (!raw) return null;
  let rec;
  try { rec = JSON.parse(raw); } catch { return null; }
  const tokRaw = await env.FILES.get('tok:' + rec.th);
  if (!tokRaw) return null;
  let tok;
  try { tok = JSON.parse(tokRaw); } catch { return null; }
  if (!Array.isArray(tok.devices) || !tok.devices.includes(deviceId)) {
    await env.FILES.delete('sub:' + deviceId);
    return null;
  }
  if (Date.now() - (tok.checked || 0) > 6 * 3600 * 1000 || tok.expiry < Date.now()) {
    const v = await verifySubscription(env, tok.token);
    if (v.error) return tok.expiry > Date.now() ? { expiry: tok.expiry } : null;
    tok.checked = Date.now();
    tok.expiry = v.active ? v.expiry : 0;
    await env.FILES.put('tok:' + rec.th, JSON.stringify(tok), { metadata: { expiry: tok.expiry } });
  }
  return tok.expiry > Date.now() ? { expiry: tok.expiry } : null;
}

function randomHex(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

// ---------- Istatistik sayaclari (gunluk tek anahtar: stat:YYYY-MM-DD) ----------
const STAT_TTL = 90 * 86400;

async function bump(env, day, inc) {
  try {
    const k = 'stat:' + day;
    let o = {};
    const raw = await env.FILES.get(k);
    if (raw) { try { o = JSON.parse(raw); } catch {} }
    for (const f of Object.keys(inc)) o[f] = (o[f] || 0) + inc[f];
    await env.FILES.put(k, JSON.stringify(o), { expirationTtl: STAT_TTL });
  } catch {}
}

async function markSeen(env, did, day) {
  try {
    const k = 'seen:' + did;
    if (await env.FILES.get(k)) return;
    await env.FILES.put(k, '1');
    await bump(env, day, { newdev: 1 });
    let t = { devices: 0 };
    const raw = await env.FILES.get('stat:total');
    if (raw) { try { t = JSON.parse(raw); } catch {} }
    t.devices = (t.devices || 0) + 1;
    await env.FILES.put('stat:total', JSON.stringify(t));
  } catch {}
}

async function pushFail(env, stage, reason) {
  try {
    let arr = [];
    const raw = await env.FILES.get('stat:lastfails');
    if (raw) { try { arr = JSON.parse(raw); } catch {} }
    arr.unshift({ t: new Date().toISOString(), s: stage, r: String(reason).slice(0, 220) });
    await env.FILES.put('stat:lastfails', JSON.stringify(arr.slice(0, 10)), { expirationTtl: 30 * 86400 });
  } catch {}
}

function safeEq(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

const ADMIN_HTML = '<!DOCTYPE html><html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>Istatistik</title>' +
'<style>body{margin:0;background:#0f141c;color:#eef3fa;font-family:system-ui,sans-serif;padding:16px;max-width:760px;margin:0 auto}h1{font-size:20px}h2{font-size:15px;margin:22px 0 8px;color:#cbd5e1}.g{display:grid;grid-template-columns:1fr 1fr;gap:8px}.c{background:#171f2b;border:1px solid #2b384d;border-radius:12px;padding:12px}.c b{display:block;font-size:24px}.c span{font-size:12px;color:#9fb0c7}input,button{font-size:15px;padding:10px 12px;border-radius:10px;border:1px solid #2b384d;background:#1e2838;color:#eef3fa}button{background:#3b82f6;border:0;font-weight:600}table{width:100%;border-collapse:collapse;font-size:12.5px}td,th{padding:6px 4px;border-bottom:1px solid #2b384d;text-align:right}td:first-child,th:first-child{text-align:left}.f{font-size:12px;border-left:3px solid #ef4444;padding:4px 8px;margin-bottom:6px;color:#fca5a5;word-break:break-word}.m{color:#9fb0c7;font-size:12px}</style></head><body>' +
'<h1>Istatistik</h1><div style="display:flex;gap:8px"><input id="k" type="password" placeholder="Yonetici anahtari" style="flex:1"><button id="go">Giris</button></div><div id="st" class="m" style="margin-top:8px"></div><div id="out"></div>' +
'<script>(function(){var $=function(i){return document.getElementById(i)};var key=sessionStorage.getItem("k")||"";if(key)$("k").value=key;' +
'function card(l,v){var d=document.createElement("div");d.className="c";var b=document.createElement("b");b.textContent=v;var s=document.createElement("span");s.textContent=l;d.appendChild(b);d.appendChild(s);return d}' +
'function h2(t){var e=document.createElement("h2");e.textContent=t;return e}' +
'async function load(){key=$("k").value.trim();if(!key)return;sessionStorage.setItem("k",key);$("st").textContent="Yukleniyor...";try{var r=await fetch("/admin/stats",{headers:{"X-Admin":key}});var d=await r.json();if(!r.ok){$("st").textContent=d.error||("Hata "+r.status);return}render(d);$("st").textContent="Guncelleme: "+new Date().toLocaleTimeString()}catch(e){$("st").textContent="Baglanti hatasi"}}' +
'function render(d){var o=$("out");o.textContent="";var t=d.today||{};o.appendChild(h2("Bugun"));var g=document.createElement("div");g.className="g";' +
'[["Derleme",t.builds||0],["Basarili",t.ok||0],["Hatali",t.fail||0],["Ucretsiz",(t.free||0)+" / "+d.freeQuota.limit],["Premium derleme",t.premium||0],["Yeni cihaz",t.newdev||0],["Limit engeli",t.limit||0],["AAB uretilen",t.aab||0]].forEach(function(x){g.appendChild(card(x[0],x[1]))});o.appendChild(g);' +
'o.appendChild(h2("Toplam"));var g2=document.createElement("div");g2.className="g";[["Toplam cihaz",d.devices||0],["Aktif premium abone",d.premiumActive||0]].forEach(function(x){g2.appendChild(card(x[0],x[1]))});o.appendChild(g2);' +
'o.appendChild(h2("Son 14 gun"));var tb=document.createElement("table");var hr=tb.insertRow();["Gun","Derl.","Basari","Hata","Yeni","Prem."].forEach(function(x){var c=document.createElement("th");c.textContent=x;hr.appendChild(c)});' +
'(d.days||[]).forEach(function(y){var r=tb.insertRow();[y.day.slice(5),y.builds||0,y.ok||0,y.fail||0,y.newdev||0,y.premium||0].forEach(function(x){r.insertCell().textContent=x})});o.appendChild(tb);' +
'o.appendChild(h2("Son hatalar"));if(!(d.lastFails||[]).length){var n=document.createElement("div");n.className="m";n.textContent="Kayit yok";o.appendChild(n)}(d.lastFails||[]).forEach(function(f){var e=document.createElement("div");e.className="f";e.textContent=f.t.slice(5,16).replace("T"," ")+" ["+f.s+"] "+f.r;o.appendChild(e)})}' +
'$("go").onclick=load;if(key)load();setInterval(function(){if(key)load()},60000)})()</' + 'script></body></html>';

function getDeviceId(req, url) {
  const raw = req.headers.get('X-Device-Id') || url.searchParams.get('d') || '';
  return /^[0-9A-Za-z_-]{8,64}$/.test(raw) ? raw : null;
}

async function getUsage(kv, day, deviceId, ip) {
  const kCred = 'cred:' + deviceId;
  const kIp = 'rl:' + day + ':ip:' + ip;
  const kAll = 'rl:' + day + ':all';
  const [c, i, a] = await Promise.all([kv.get(kCred), kv.get(kIp), kv.get(kAll)]);
  return {
    kCred, kIp, kAll,
    used: parseInt(c || '0', 10),
    nIp: parseInt(i || '0', 10),
    nAll: parseInt(a || '0', 10),
  };
}

function remainingOf(u) {
  return Math.max(0, FREE_CREDITS - u.used);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;

    const cors = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET,POST,PUT,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type,X-Device-Id,X-Secret,X-Admin',
      'Access-Control-Max-Age': '86400',
    };

    const json = (o, s = 200) =>
      new Response(JSON.stringify(o), {
        status: s,
        headers: { ...cors, 'Content-Type': 'application/json; charset=utf-8' },
      });

    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    const hit = async (body, status) => { await bump(env, day, { limit: 1 }); return json(body, status); };
    if (!env.FILES) return json({ error: 'FILES KV baglantisi yok' }, 500);

    const isUserRoute =
      (req.method === 'GET' && path === '/account') ||
      (req.method === 'POST' && path === '/build') ||
      (req.method === 'GET' && (path.startsWith('/status/') || path.startsWith('/download/')));

    let deviceId = null;
    const ip = req.headers.get('CF-Connecting-IP') || 'bilinmiyor';
    const day = new Date().toISOString().slice(0, 10);

    if (isUserRoute) {
      deviceId = getDeviceId(req, url);
      if (!deviceId) return json({ error: 'Cihaz kimligi gecersiz' }, 400);
      await markSeen(env, deviceId, day);
    }

    // ---------- Kullanici: kalan hak ----------
    if (req.method === 'GET' && path === '/account') {
      const prem = await getPremium(env, deviceId);
      if (prem) {
        const used = parseInt((await env.FILES.get('pday:' + day + ':' + deviceId)) || '0', 10);
        return json({ premium: true, expiry: prem.expiry, credits: Math.max(0, PREMIUM_DAILY - used), limit: PREMIUM_DAILY, aab: true });
      }
      const u = await getUsage(env.FILES, day, deviceId, ip);
      return json({ premium: false, credits: remainingOf(u), limit: FREE_CREDITS, aab: false });
    }

    // ---------- Kullanici: derleme baslat ----------
    if (req.method === 'POST' && path === '/build') {
      const usage = await getUsage(env.FILES, day, deviceId, ip);
      const prem = await getPremium(env, deviceId);
      const pKey = 'pday:' + day + ':' + deviceId;
      const pUsed = prem ? parseInt((await env.FILES.get(pKey)) || '0', 10) : 0;
      if (!prem && usage.used >= FREE_CREDITS) {
        return hit({ error: '5 ucretsiz APK hakkin bitti. Devam etmek icin Premium abonelik gerekir.', code: 'limit_reached', credits: 0, limit: FREE_CREDITS }, 402);
      }
      if (prem && pUsed >= PREMIUM_DAILY) {
        return hit({ error: 'Bugunluk premium derleme siniri (' + PREMIUM_DAILY + ') doldu. Yarin tekrar dene.', code: 'limit_reached', credits: 0, limit: PREMIUM_DAILY, premium: true }, 429);
      }
      const kFree = 'rl:' + day + ':free';
      const freeN = prem ? 0 : parseInt((await env.FILES.get(kFree)) || '0', 10);
      if (!prem && freeN >= FREE_GLOBAL_DAILY) {
        return hit({ error: 'Bugunluk ucretsiz derleme kontenjani doldu. Yarin tekrar dene ya da Premium\'a gec.', code: 'daily_limit' }, 429);
      }
      if (usage.nAll >= GLOBAL_DAILY || usage.nIp >= PER_IP_DAILY) {
        return hit({ error: 'Bugunluk derleme siniri doldu. Yarin tekrar dene.', code: 'daily_limit' }, 429);
      }

      let form;
      try {
        form = await req.formData();
      } catch {
        return json({ error: 'Form verisi okunamadi' }, 400);
      }

      const file = form.get('zip');
      const appName = (form.get('appName') || '').toString().trim();
      const pkg = (form.get('packageName') || '').toString().trim();
      const versionName = (form.get('versionName') || '1.0.0').toString().trim();
      const versionCode = parseInt((form.get('versionCode') || '1').toString(), 10);
      const orientation = (form.get('orientation') || 'unspecified').toString();
      const icon = form.get('icon');
      const signMode = (form.get('signMode') || 'new').toString();
      const splashColor = (form.get('splashColor') || '#12161c').toString().trim();
      const fullscreen = form.get('fullscreen') === 'true';

      let permissions = [];
      try {
        const rawPermissions = form.get('permissions');
        permissions = rawPermissions ? JSON.parse(rawPermissions.toString()) : [];
        if (
          !Array.isArray(permissions) ||
          permissions.some((p) => typeof p !== 'string' || !PERMISSION_WHITELIST.has(p))
        ) {
          return json({ error: 'Izin listesi gecersiz' }, 400);
        }
        permissions = [...new Set(permissions)];
      } catch {
        return json({ error: 'Izin listesi gecersiz' }, 400);
      }

      let plugins = [];
      try {
        const rawPlugins = form.get('plugins');
        plugins = rawPlugins ? JSON.parse(rawPlugins.toString()) : [];
        if (!Array.isArray(plugins) || plugins.some((x) => typeof x !== 'string' || !PLUGIN_WHITELIST.has(x))) {
          return json({ error: 'Eklenti listesi gecersiz' }, 400);
        }
        plugins = [...new Set(plugins)];
      } catch {
        return json({ error: 'Eklenti listesi gecersiz' }, 400);
      }
      const admobAppId = (form.get('admobAppId') || '').toString().trim();
      if (plugins.includes('admob') && admobAppId && !/^ca-app-pub-\d{16}~\d{10}$/.test(admobAppId)) {
        return json({ error: 'AdMob uygulama kimligi gecersiz (ca-app-pub-xxxxxxxxxxxxxxxx~yyyyyyyyyy)' }, 400);
      }

      if (!file || typeof file === 'string') return json({ error: 'Dosya yok' }, 400);
      if (file.size > 20 * 1024 * 1024) return json({ error: 'Dosya en fazla 20 MB' }, 400);
      if (!/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/.test(pkg)) return json({ error: 'Paket adi gecersiz' }, 400);
      if (!appName || appName.length > 40 || /["$`\\]/.test(appName)) return json({ error: 'Uygulama adi gecersiz' }, 400);
      if (!/^[0-9A-Za-z._-]{1,20}$/.test(versionName)) return json({ error: 'Surum adi gecersiz' }, 400);
      if (!Number.isInteger(versionCode) || versionCode < 1 || versionCode > 2100000000) return json({ error: 'Surum numarasi gecersiz' }, 400);
      if (!['portrait', 'landscape', 'unspecified', 'auto'].includes(orientation)) return json({ error: 'Ekran yonu gecersiz' }, 400);
      if (!['new', 'own'].includes(signMode)) return json({ error: 'Imzalama secenegi gecersiz' }, 400);
      if (!/^#[0-9a-fA-F]{6}$/.test(splashColor)) return json({ error: 'Acilis rengi gecersiz' }, 400);

      let ukey = null, alias = '', storePass = '', keyPass = '';
      if (signMode === 'own') {
        const kf = form.get('keystore');
        alias = (form.get('alias') || '').toString().trim();
        storePass = (form.get('storePassword') || '').toString();
        keyPass = (form.get('keyPassword') || '').toString() || storePass;

        if (!kf || typeof kf === 'string' || kf.size === 0) return json({ error: 'Anahtar dosyasi yok' }, 400);
        if (kf.size > 200 * 1024) return json({ error: 'Anahtar dosyasi cok buyuk' }, 400);
        if (!alias || alias.length > 64 || /[\r\n]/.test(alias)) return json({ error: 'Anahtar takma adi gecersiz' }, 400);
        if (!storePass || storePass.length > 128 || keyPass.length > 128 || /[\r\n]/.test(storePass + keyPass))
          return json({ error: 'Anahtar sifresi gecersiz' }, 400);

        ukey = await kf.arrayBuffer();
      }

      let iconBuf = null;
      if (icon && typeof icon !== 'string' && icon.size > 0) {
        if (icon.size > 1024 * 1024) return json({ error: 'Ikon en fazla 1 MB' }, 400);
        iconBuf = await icon.arrayBuffer();
        const head = new Uint8Array(iconBuf.slice(0, 8));
        if (!PNG_SIG.every((b, i) => head[i] === b)) return json({ error: 'Ikon PNG olmali' }, 400);
      }

      const id = crypto.randomUUID();

      if (iconBuf) await env.FILES.put('icon:' + id, iconBuf, { expirationTtl: TTL });
      if (signMode === 'own') {
        await env.FILES.put('ukeystore:' + id, ukey, { expirationTtl: TTL });
        await env.FILES.put('sign:' + id, JSON.stringify({ alias, storePass, keyPass }), { expirationTtl: TTL });
      }
      await env.FILES.put('zip:' + id, await file.arrayBuffer(), { expirationTtl: TTL });
      await env.FILES.put('status:' + id, 'queued', { expirationTtl: TTL });
      await env.FILES.put('owner:' + id, deviceId, { expirationTtl: TTL });
      if (!prem) await env.FILES.put('noaab:' + id, '1', { expirationTtl: TTL });

      const r = await fetch(
        `https://api.github.com/repos/${env.GH_REPO}/actions/workflows/build.yml/dispatches`,
        {
          method: 'POST',
          headers: {
            Authorization: 'Bearer ' + env.GH_TOKEN,
            Accept: 'application/vnd.github+json',
            'User-Agent': 'apk-builder',
            'X-GitHub-Api-Version': '2022-11-28',
          },
          body: JSON.stringify({
            ref: 'main',
            inputs: {
              app_name: appName,
              package_name: pkg,
              job_id: id,
              version_name: versionName,
              version_code: String(versionCode),
              orientation: orientation === 'auto' ? 'unspecified' : orientation,
              permissions: JSON.stringify(permissions),
              fullscreen: fullscreen ? 'true' : 'false',
              has_icon: iconBuf ? 'true' : 'false',
              sign_mode: signMode,
              splash_color: splashColor,
              plugins: JSON.stringify(plugins),
              admob_app_id: plugins.includes('admob') ? admobAppId : '',
              build_aab: prem ? 'true' : 'false',
            },
          }),
        }
      );

      if (r.status !== 204) {
        for (const k of ['owner', 'status', 'zip', 'icon', 'ukeystore', 'sign', 'noaab']) {
          await env.FILES.delete(k + ':' + id);
        }
        const detail = (await r.text()).slice(0, 200);
        return json({ error: 'GitHub tetiklenemedi (' + r.status + '): ' + detail }, 502);
      }

      if (prem) await env.FILES.put(pKey, String(pUsed + 1), { expirationTtl: RL_TTL });
      else {
        await env.FILES.put(usage.kCred, String(usage.used + 1));
        await env.FILES.put(kFree, String(freeN + 1), { expirationTtl: RL_TTL });
      }
      await env.FILES.put(usage.kIp, String(usage.nIp + 1), { expirationTtl: RL_TTL });
      await env.FILES.put(usage.kAll, String(usage.nAll + 1), { expirationTtl: RL_TTL });

      await bump(env, day, { builds: 1, [prem ? 'premium' : 'free']: 1 });
      if (prem) return json({ id, credits: Math.max(0, PREMIUM_DAILY - (pUsed + 1)), limit: PREMIUM_DAILY, premium: true });
      return json({ id, credits: remainingOf({ used: usage.used + 1 }), limit: FREE_CREDITS, premium: false });
    }

    // ---------- Kullanici: durum ----------
    if (req.method === 'GET' && path.startsWith('/status/')) {
      const id = path.split('/')[2] || '';
      if (!/^[0-9a-f-]{36}$/i.test(id)) return json({ error: 'Gecersiz is numarasi' }, 400);

      const owner = await env.FILES.get('owner:' + id);
      if (!owner) return json({ error: 'Is bulunamadi veya suresi doldu' }, 404);
      if (owner !== deviceId) return json({ error: 'Bu ise erisim iznin yok' }, 403);

      const s = await env.FILES.get('status:' + id);
      const stage = s === 'queued' ? (await env.FILES.get('stage:' + id)) || '' : '';
      const reason = s === 'failed' ? (await env.FILES.get('reason:' + id)) || '' : '';
      const code = s === 'failed' ? (await env.FILES.get('code:' + id)) || '' : '';
      return json({ status: s || 'unknown', stage, reason, code });
    }

    // ---------- Kullanici: indirme (?d=cihazKimligi ile) ----------
    if (req.method === 'GET' && path.startsWith('/download/')) {
      const id = path.split('/')[2] || '';
      if (!/^[0-9a-f-]{36}$/i.test(id)) return json({ error: 'Gecersiz is numarasi' }, 400);

      const owner = await env.FILES.get('owner:' + id);
      if (!owner) return json({ error: 'Is bulunamadi veya suresi doldu' }, 404);
      if (owner !== deviceId) return json({ error: 'Bu dosyaya erisim iznin yok' }, 403);

      const t = url.searchParams.get('type');
      const type = FILE_TYPES[t] ? t : 'apk';
      if (type === 'aab' && (await env.FILES.get('noaab:' + id))) {
        return json({ error: 'AAB indirme ucretsiz pakette kapali. Premium abonelik gerekir.', code: 'aab_locked' }, 402);
      }
      const buf = await env.FILES.get(type + ':' + id, 'arrayBuffer');
      if (!buf) return json({ error: 'Dosya yok' }, 404);

      return new Response(buf, {
        headers: {
          ...cors,
          'Content-Type': FILE_TYPES[type],
          'Content-Disposition': 'attachment; filename="' + FILE_NAMES[type] + '"',
          'Cache-Control': 'private, no-store',
        },
      });
    }

    // ---------- Yonetici istatistikleri ----------
    if (req.method === 'GET' && path === '/admin') {
      return new Response(ADMIN_HTML, {
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'",
          'X-Content-Type-Options': 'nosniff',
          'X-Robots-Tag': 'noindex',
          'Cache-Control': 'no-store',
        },
      });
    }
    if (req.method === 'GET' && path === '/admin/stats') {
      if (!env.ADMIN_SECRET) return json({ error: 'ADMIN_SECRET tanimli degil' }, 503);
      const ak = 'adm:' + day + ':' + ip;
      const fails = parseInt((await env.FILES.get(ak)) || '0', 10);
      if (fails >= 10) return json({ error: 'Cok fazla hatali deneme' }, 429);
      if (!safeEq(req.headers.get('X-Admin') || '', env.ADMIN_SECRET)) {
        await env.FILES.put(ak, String(fails + 1), { expirationTtl: RL_TTL });
        return json({ error: 'yetkisiz' }, 401);
      }
      const days = [];
      for (let i = 0; i < 14; i++) {
        const d = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
        let o = {};
        const raw = await env.FILES.get('stat:' + d);
        if (raw) { try { o = JSON.parse(raw); } catch {} }
        days.push(Object.assign({ day: d }, o));
      }
      let totals = {};
      const tr = await env.FILES.get('stat:total');
      if (tr) { try { totals = JSON.parse(tr); } catch {} }
      let active = 0, cursor;
      try {
        for (let page = 0; page < 5; page++) {
          const r = await env.FILES.list({ prefix: 'tok:', cursor });
          for (const k of r.keys) if (k.metadata && k.metadata.expiry > Date.now()) active++;
          if (r.list_complete) break;
          cursor = r.cursor;
        }
      } catch {}
      let lastFails = [];
      const lf = await env.FILES.get('stat:lastfails');
      if (lf) { try { lastFails = JSON.parse(lf); } catch {} }
      return json({
        today: days[0],
        days,
        devices: totals.devices || 0,
        premiumActive: active,
        freeQuota: { limit: FREE_GLOBAL_DAILY },
        lastFails,
      });
    }

    // ---------- Premium abonelik dogrulama ----------
    if (req.method === 'POST' && path === '/premium/verify') {
      const did = getDeviceId(req, url);
      if (!did) return json({ error: 'Cihaz kimligi gecersiz' }, 400);
      let b;
      try { b = await req.json(); } catch { return json({ error: 'Gecersiz veri' }, 400); }
      const token = typeof b.token === 'string' ? b.token.trim() : '';
      if (!/^[A-Za-z0-9._\-]{20,600}$/.test(token)) return json({ error: 'Satin alma kodu gecersiz' }, 400);

      const vk = 'vr:' + day + ':' + did;
      const vn = parseInt((await env.FILES.get(vk)) || '0', 10);
      if (vn >= 20) return json({ error: 'Cok fazla deneme. Yarin tekrar dene.' }, 429);
      await env.FILES.put(vk, String(vn + 1), { expirationTtl: RL_TTL });

      const v = await verifySubscription(env, token);
      if (v.error === 'config') return json({ error: 'Abonelik dogrulama henuz yapilandirilmamis' }, 503);
      if (v.error) return json({ error: 'Abonelik dogrulanamadi (' + v.error + '). Biraz sonra tekrar dene.' }, 502);
      if (!v.active) return json({ error: 'Bu satin alma su an gecerli bir abonelik degil', code: 'not_active' }, 402);

      const th = await sha256Hex(token);
      let rec = { token, devices: [], expiry: 0, checked: 0 };
      const old = await env.FILES.get('tok:' + th);
      if (old) { try { rec = Object.assign(rec, JSON.parse(old)); } catch {} }
      if (!rec.devices.includes(did)) rec.devices.push(did);
      while (rec.devices.length > MAX_SUB_DEVICES) rec.devices.shift();
      rec.token = token;
      rec.expiry = v.expiry;
      rec.checked = Date.now();
      await env.FILES.put('tok:' + th, JSON.stringify(rec), { metadata: { expiry: rec.expiry } });
      await env.FILES.put('sub:' + did, JSON.stringify({ th }));
      await bump(env, day, { verify: 1 });
      return json({ premium: true, expiry: v.expiry });
    }

    // ---------- Herkese acik gizlilik politikasi sayfasi ----------
    if (req.method === 'GET' && path.startsWith('/p/')) {
      const pid = path.split('/')[2] || '';
      if (!/^[0-9a-f]{16}$/.test(pid)) return new Response('Not found', { status: 404 });
      const doc = await env.FILES.get('policy:' + pid);
      if (!doc) return new Response('Not found', { status: 404 });
      return new Response(doc, {
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'X-Content-Type-Options': 'nosniff',
          'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'",
          'Cache-Control': 'public, max-age=300',
        },
      });
    }

    if (req.method === 'POST' && path === '/policy') {
      const did = getDeviceId(req, url);
      if (!did) return json({ error: 'Cihaz kimligi gecersiz' }, 400);
      let b;
      try { b = await req.json(); } catch { return json({ error: 'Gecersiz veri' }, 400); }
      const clean = (v, n) => String(v || '').replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, n);
      const o = {
        appName: clean(b.appName, 40),
        dev: clean(b.dev, 60),
        email: clean(b.email, 80),
        lang: b.lang === 'en' ? 'en' : 'tr',
        account: !!b.account,
        server: !!b.server,
        perms: Array.isArray(b.perms) ? b.perms.filter((x) => PERMISSION_WHITELIST.has(x)) : [],
        plugins: Array.isArray(b.plugins) ? b.plugins.filter((x) => PLUGIN_WHITELIST.has(x)) : [],
      };
      if (!o.appName || !o.dev) return json({ error: 'Uygulama adi ve gelistirici adi gerekli' }, 400);
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(o.email)) return json({ error: 'Gecerli bir e-posta girin' }, 400);

      let pid = typeof b.id === 'string' && /^[0-9a-f]{16}$/.test(b.id) ? b.id : '';
      if (pid) {
        const owner = await env.FILES.get('powner:' + pid);
        if (owner !== did) pid = '';
      }
      if (!pid) {
        const cnt = parseInt((await env.FILES.get('pcnt:' + did)) || '0', 10);
        if (cnt >= 10) return json({ error: 'En fazla 10 politika sayfasi olusturabilirsin' }, 429);
        pid = randomHex(8);
        await env.FILES.put('pcnt:' + did, String(cnt + 1));
        await env.FILES.put('powner:' + pid, did);
      }
      await env.FILES.put('policy:' + pid, buildPolicy(o));
      await bump(env, day, { policy: 1 });
      return json({ id: pid, url: url.origin + '/p/' + pid });
    }

    // ---------- GitHub: sadece gizli anahtarla ----------
    if (!env.WORKER_SECRET || req.headers.get('X-Secret') !== env.WORKER_SECRET)
      return json({ error: 'yetkisiz' }, 401);

    const id = path.split('/')[2] || '';

    if (req.method === 'GET' && path.startsWith('/zip/')) {
      const buf = await env.FILES.get('zip:' + id, 'arrayBuffer');
      if (!buf) return json({ error: 'Dosya yok' }, 404);
      return new Response(buf, { headers: { 'Content-Type': 'application/zip' } });
    }

    if (req.method === 'GET' && path.startsWith('/icon/')) {
      const buf = await env.FILES.get('icon:' + id, 'arrayBuffer');
      if (!buf) return json({ error: 'Ikon yok' }, 404);
      return new Response(buf, { headers: { 'Content-Type': 'image/png' } });
    }

    if (req.method === 'GET' && path.startsWith('/sign/')) {
      const v = await env.FILES.get('sign:' + id);
      if (!v) return json({ error: 'Bilgi yok' }, 404);
      await env.FILES.delete('sign:' + id);
      return new Response(v, { headers: { 'Content-Type': 'application/json' } });
    }

    if (req.method === 'GET' && path.startsWith('/ukeystore/')) {
      const buf = await env.FILES.get('ukeystore:' + id, 'arrayBuffer');
      if (!buf) return json({ error: 'Anahtar yok' }, 404);
      await env.FILES.delete('ukeystore:' + id);
      return new Response(buf, { headers: { 'Content-Type': 'application/octet-stream' } });
    }

    if (req.method === 'PUT' && path.startsWith('/result/')) {
      const t = url.searchParams.get('type');
      const type = FILE_TYPES[t] ? t : 'aab';
      await env.FILES.put(type + ':' + id, await req.arrayBuffer(), { expirationTtl: TTL });
      const noAab = await env.FILES.get('noaab:' + id);
      if (type === 'aab' || (type === 'apk' && noAab)) {
        await env.FILES.put('status:' + id, 'done', { expirationTtl: TTL });
        await bump(env, day, type === 'aab' ? { ok: 1, aab: 1 } : { ok: 1 });
      }
      return json({ ok: true });
    }

    if (req.method === 'POST' && path.startsWith('/progress/')) {
      const stage = url.searchParams.get('stage') || '';
      if (!STAGES.includes(stage)) return json({ error: 'gecersiz asama' }, 400);
      await env.FILES.put('stage:' + id, stage, { expirationTtl: TTL });
      return json({ ok: true });
    }

    if (req.method === 'POST' && path.startsWith('/fail/')) {
      const reason = ((await req.text()) || '').slice(0, 450);
      const code = (url.searchParams.get('code') || '').replace(/[^a-z]/g, '').slice(0, 20);
      await env.FILES.put('code:' + id, code, { expirationTtl: TTL });
      await env.FILES.put('reason:' + id, reason, { expirationTtl: TTL });
      await env.FILES.put('status:' + id, 'failed', { expirationTtl: TTL });
      const sm = reason.match(/(?:asama|stage): ([a-z]+)/i);
      const failStage = sm ? sm[1].toLowerCase() : 'unknown';
      await bump(env, day, { fail: 1, ['fail_' + failStage]: 1 });
      await pushFail(env, failStage, reason);
      return json({ ok: true });
    }

    return json({ error: 'bulunamadi' }, 404);
  },
};
