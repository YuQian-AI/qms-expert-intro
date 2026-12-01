/**
 * 质规智囊看板加密构建脚本
 * 用法：VAULT_PW='密码' node build.js
 * 读取 app-source.html（完整看板源码），AES-256-GCM 加密后生成 index.html（解密加载壳）。
 * app-source.html 不入库（已在 .gitignore），密码不写入任何入库文件。
 */
const fs = require("fs");
const crypto = require("crypto");

const PASSWORD = process.env.VAULT_PW;
const SRC = "app-source.html";
const OUT = "index.html";
const ITER = 150000;

if (!PASSWORD) { console.error("缺少密码：请以 VAULT_PW='...' node build.js 运行"); process.exit(1); }

const plain = fs.readFileSync(SRC, "utf8");
const salt = crypto.randomBytes(16);
const iv = crypto.randomBytes(12);
const key = crypto.pbkdf2Sync(PASSWORD, salt, ITER, 32, "sha256");
const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
const ct = Buffer.concat([cipher.update(plain, "utf8"), cipher.final(), cipher.getAuthTag()]);
const payload = Buffer.concat([salt, iv, ct]).toString("base64");

const shell = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title>质规智囊 · 合规情报看板（受控访问）</title>
<style>
  * { margin:0; padding:0; box-sizing:border-box; }
  body {
    font-family: "Microsoft YaHei", "PingFang SC", "Segoe UI", sans-serif;
    min-height:100vh; display:flex; align-items:center; justify-content:center;
    background: linear-gradient(135deg, #053e2e 0%, #046c4e 55%, #0e9f6e 100%);
    color:#1a2332;
  }
  .gate {
    background:#fff; border-radius:16px; padding:38px 36px; width:min(92vw,380px);
    box-shadow:0 24px 70px rgba(0,0,0,.35); text-align:center;
  }
  .gate .logo { font-size:34px; margin-bottom:8px; }
  .gate h1 { font-size:20px; color:#046c4e; letter-spacing:1px; margin-bottom:6px; }
  .gate p { font-size:13px; color:#718096; margin-bottom:22px; line-height:1.6; }
  .gate input {
    width:100%; padding:12px 14px; border:1.5px solid #e2e8f0; border-radius:10px;
    font-size:15px; outline:none; transition:border .2s; letter-spacing:1px;
  }
  .gate input:focus { border-color:#0e9f6e; }
  .gate button {
    width:100%; margin-top:14px; padding:12px; border:none; border-radius:10px;
    background:#046c4e; color:#fff; font-size:15px; font-weight:600; cursor:pointer;
    letter-spacing:2px; transition:background .2s;
  }
  .gate button:hover { background:#0e9f6e; }
  .gate .err { display:none; margin-top:12px; font-size:13px; color:#c53030; }
  .gate .err.show { display:block; }
  .gate .note { margin-top:18px; font-size:11.5px; color:#a0aec0; line-height:1.6; }
</style>
</head>
<body>
<div class="gate">
  <div class="logo">🔐</div>
  <h1>质规智囊 · 合规情报看板</h1>
  <p>本页面为受控访问内容<br>请输入访问密码解锁</p>
  <input type="password" id="pw" placeholder="访问密码" autocomplete="off" autofocus>
  <button id="btn">解 锁</button>
  <div class="err" id="err">密码不正确，请重新输入</div>
  <div class="note">内容经 AES-256-GCM 加密 · 密码验证在本地完成<br>未经授权请勿尝试访问</div>
</div>
<script>
const PAYLOAD = "${payload}";
const ITER = ${ITER};
function b2u(b){ const u=new Uint8Array(b.length); for(let i=0;i<b.length;i++) u[i]=b.charCodeAt(i); return u; }
async function unlock(pw){
  const raw = b2u(atob(PAYLOAD));
  const salt = raw.slice(0,16), iv = raw.slice(16,28), ct = raw.slice(28);
  const km = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({name:"PBKDF2", salt, iterations:ITER, hash:"SHA-256"}, km, {name:"AES-GCM", length:256}, false, ["decrypt"]);
  const pt = await crypto.subtle.decrypt({name:"AES-GCM", iv}, key, ct);
  return new TextDecoder().decode(pt);
}
async function tryUnlock(){
  const pw = document.getElementById("pw").value;
  if(!pw) return;
  const btn = document.getElementById("btn");
  btn.disabled = true; btn.textContent = "解密中…";
  try {
    const html = await unlock(pw);
    document.open(); document.write(html); document.close();
  } catch(e) {
    document.getElementById("err").classList.add("show");
    btn.disabled = false; btn.textContent = "解 锁";
    document.getElementById("pw").select();
  }
}
document.getElementById("btn").addEventListener("click", tryUnlock);
document.getElementById("pw").addEventListener("keydown", e => { if(e.key === "Enter") tryUnlock(); });
</script>
</body>
</html>
`;
fs.writeFileSync(OUT, shell);
console.log("已生成加密壳页面:", OUT, "（密文", payload.length, "base64 字符）");
