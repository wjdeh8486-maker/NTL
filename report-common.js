/* 고충·윤리 신고: 암호화와 통신. 접수 화면과 담당자 화면이 함께 씁니다.
   접수 내용은 브라우저에서 담당자의 공개키로 암호화한 뒤 보내므로 서버(구글 시트)에는 암호문만 남습니다. */
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
const te = new TextEncoder(), td = new TextDecoder(), S = crypto.subtle;
const b64 = b => { const u = new Uint8Array(b); let s = ''; for (let i = 0; i < u.length; i += 8192) s += String.fromCharCode(...u.subarray(i, i + 8192)); return btoa(s); };
const un64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const sha = async t => hex(await S.digest('SHA-256', te.encode(t)));
const RSA = { name: 'RSA-OAEP', hash: 'SHA-256' };

let ONCE = false;
async function api(action, body = {}) {
  if (typeof REPORT_API !== 'string' || !REPORT_API) throw new Error('접수 서버가 아직 연결되지 않았습니다.');
  let r; const pack = JSON.stringify({ action, ...body });
  /* 응답만 끊긴 경우 같은 내용을 한 번 더 보낸다. 서버가 중복을 거르는 버전(once)일 때만 */
  for (let left = ONCE && ['submit', 'say', 'update'].includes(action) ? 1 : 0; !r; left--) {
    try { r = await (await fetch(REPORT_API, { method: 'POST', headers: { 'Content-Type': 'text/plain;charset=utf-8' }, body: pack })).json(); }
    catch (e) { if (left < 1) throw new Error('서버의 응답을 받지 못했습니다. 인터넷 연결을 확인하고 내용을 그대로 둔 채 다시 눌러 주세요.'); await new Promise(z => setTimeout(z, 1500)); }
  }
  if (action === 'config' && r.once) ONCE = true;
  if (!r.ok) throw new Error(r.error || '처리하지 못했습니다.');
  return r;
}
const aesEnc = async (key, obj) => { const iv = rnd(12); return { iv: b64(iv), ct: b64(await S.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(obj)))) }; };
const aesDec = async (key, o) => JSON.parse(td.decode(await S.decrypt({ name: 'AES-GCM', iv: un64(o.iv) }, key, un64(o.ct))));

/* 담당자 모두가 각자의 비밀번호로 열 수 있게 암호화 */
async function sealFor(officers, obj) {
  const raw = rnd(32), key = await S.importKey('raw', raw, 'AES-GCM', false, ['encrypt']), k = {};
  for (const o of officers) k[o.id] = b64(await S.encrypt(RSA, await S.importKey('spki', un64(o.pub), RSA, false, ['encrypt']), raw));
  return { ...(await aesEnc(key, obj)), k };
}
async function openWith(priv, id, o) { return aesDec(await S.importKey('raw', await S.decrypt(RSA, priv, un64(o.k[id])), 'AES-GCM', false, ['decrypt']), o); }

/* 확인코드: 신고자와 담당자가 주고받는 글의 열쇠 (80비트) */
const ABC = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const newCode = () => [...rnd(16)].map(x => ABC[x & 31]).join('').replace(/(.{4})(?=.)/g, '$1-');
const cleanCode = c => c.toUpperCase().replace(/[^0-9A-Z]/g, '');
const codeToken = c => sha('token:' + cleanCode(c));
const codeKey = async c => S.importKey('raw', await S.digest('SHA-256', te.encode('key:' + cleanCode(c))), 'AES-GCM', false, ['encrypt', 'decrypt']);

/* 담당자 비밀번호: 로그인용과 열쇠 잠금용을 따로 만들어 서버는 열쇠를 풀 수 없음 */
async function passKeys(pw, salt) {
  const base = await S.importKey('raw', te.encode(pw.normalize('NFC')), 'PBKDF2', false, ['deriveBits', 'deriveKey']);
  const p = t => ({ name: 'PBKDF2', hash: 'SHA-256', iterations: 310000, salt: te.encode(salt + ':' + t) });
  return { auth: hex(await S.deriveBits(p('auth'), base, 256)), wrap: await S.deriveKey(p('wrap'), base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']) };
}
const lockKey = async (wrap, pkcs8) => { const iv = rnd(12); return JSON.stringify({ iv: b64(iv), ct: b64(await S.encrypt({ name: 'AES-GCM', iv }, wrap, pkcs8)) }); };
const unlockKey = async (wrap, t) => { const o = JSON.parse(t); return S.decrypt({ name: 'AES-GCM', iv: un64(o.iv) }, wrap, un64(o.ct)); };

const KINDS = ['근로조건·근무환경', '직장 내 괴롭힘', '성희롱·성폭력', '윤리 위반·부당한 요구', '공정거래 위반', '안전 문제', '기타'];
const STATES = ['접수', '확인 중', '조치 중', '완료'];
const ymd = t => new Date(t).toLocaleDateString('sv-SE', { timeZone: 'Asia/Seoul' });
const when = t => new Date(t).toLocaleString('ko-KR', { timeZone: 'Asia/Seoul', dateStyle: 'medium', timeStyle: 'short' });
async function busy(btn, msg, fn) { const t = btn.textContent; btn.disabled = true; btn.textContent = '처리 중…'; msg.textContent = ''; msg.className = 'msg'; try { await fn(); } catch (e) { msg.textContent = e.message || '처리하지 못했습니다.'; msg.className = 'msg bad'; } btn.disabled = false; btn.textContent = t; }
