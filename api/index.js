const crypto = require("crypto");
const { promisify } = require("util");
const scrypt = promisify(crypto.scrypt);

const URL_ = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
const TOK_ = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
const SECRET = process.env.SESSION_SECRET;

async function redis(...cmd) {
  const r = await fetch(URL_, { method: "POST", headers: { Authorization: "Bearer " + TOK_ }, body: JSON.stringify(cmd) });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}
const falha = (http, msg) => Object.assign(new Error(msg), { http });
const hmac = (b) => crypto.createHmac("sha256", SECRET).update(b).digest("base64url");
function assina(p) { const b = Buffer.from(JSON.stringify(p)).toString("base64url"); return b + "." + hmac(b); }
function confere(t) {
  if (!t || !t.includes(".")) return null;
  const [b, s] = t.split("."), e = hmac(b);
  if (s.length !== e.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(e))) return null;
  try { const p = JSON.parse(Buffer.from(b, "base64url").toString()); return p.exp > Date.now() ? p : null; } catch { return null; }
}
const sha = (x) => crypto.createHash("sha256").update(String(x)).digest();
const igual = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));
const gerarHash = async (senha, salt) => (await scrypt(senha, salt, 32)).toString("hex");
const nomeOk = (n) => typeof n === "string" && n.trim().length >= 3 && n.trim().length <= 30;
const senhaOk = (s) => typeof s === "string" && s.length >= 6 && s.length <= 100;
const sessao = (u) => ({ nome: u.nome, token: assina({ id: u.id, h: u.hash.slice(0, 12), exp: Date.now() + 365 * 864e5 }) });

async function limite(ip) {
  const k = "rl:" + ip, n = await redis("INCR", k);
  if (n === 1) await redis("EXPIRE", k, 600);
  if (n > 30) throw falha(429, "Muitas tentativas. Aguarde alguns minutos.");
}
async function usuarioDe(tok) {
  const p = confere(tok);
  if (!p || !p.id) throw falha(401, "Sessão expirada.");
  const raw = await redis("GET", "user:" + p.id);
  if (!raw) throw falha(401, "Esta conta não existe mais.");
  const u = JSON.parse(raw);
  if (u.hash.slice(0, 12) !== p.h) throw falha(401, "Sessão expirada.");
  return u;
}
function exigeAdmin(tok) { const p = confere(tok); if (!p || !p.adm) throw falha(401, "Acesso negado."); }

async function acoes(b, tok, ip) {
  switch (b.acao) {
    case "registrar": {
      await limite(ip);
      if (!nomeOk(b.nome)) throw falha(400, "O nome deve ter de 3 a 30 caracteres.");
      if (!senhaOk(b.senha)) throw falha(400, "A senha deve ter pelo menos 6 caracteres.");
      const nome = b.nome.trim(), chave = nome.toLowerCase(), id = crypto.randomBytes(9).toString("hex");
      if ((await redis("SET", "nome:" + chave, id, "NX")) !== "OK") throw falha(409, "Esse nome já está em uso.");
      const salt = crypto.randomBytes(16).toString("hex");
      const u = { id, nome, chave, salt, hash: await gerarHash(b.senha, salt), criado: Date.now() };
      await redis("SET", "user:" + id, JSON.stringify(u));
      await redis("SADD", "users", id);
      return sessao(u);
    }
    case "entrar": {
      await limite(ip);
      const id = await redis("GET", "nome:" + String(b.nome || "").trim().toLowerCase());
      const raw = id && (await redis("GET", "user:" + id));
      const u = raw && JSON.parse(raw);
      const h = u && (await gerarHash(String(b.senha || ""), u.salt));
      if (!u || h.length !== u.hash.length || !crypto.timingSafeEqual(Buffer.from(h), Buffer.from(u.hash))) throw falha(401, "Nome ou senha incorretos.");
      return sessao(u);
    }
    case "eu": {
      const u = await usuarioDe(tok);
      const d = await redis("GET", "dados:" + u.id);
      return { nome: u.nome, dados: d ? JSON.parse(d) : null };
    }
    case "salvarDados": {
      const u = await usuarioDe(tok);
      const s = JSON.stringify(b.dados);
      if (!b.dados || typeof b.dados !== "object" || s.length > 400000) throw falha(400, "Dados inválidos.");
      await redis("SET", "dados:" + u.id, s);
      return { ok: true };
    }
    case "alterarPerfil": {
      const u = await usuarioDe(tok);
      await limite(ip);
      const h = await gerarHash(String(b.senhaAtual || ""), u.salt);
      if (h.length !== u.hash.length || !crypto.timingSafeEqual(Buffer.from(h), Buffer.from(u.hash))) throw falha(401, "Senha atual incorreta.");
      if (b.novoNome) {
        if (!nomeOk(b.novoNome)) throw falha(400, "O nome deve ter de 3 a 30 caracteres.");
        const nome = b.novoNome.trim(), chave = nome.toLowerCase();
        if (chave !== u.chave) {
          if ((await redis("SET", "nome:" + chave, u.id, "NX")) !== "OK") throw falha(409, "Esse nome já está em uso.");
          await redis("DEL", "nome:" + u.chave);
          u.chave = chave;
        }
        u.nome = nome;
      }
      if (b.novaSenha) {
        if (!senhaOk(b.novaSenha)) throw falha(400, "A nova senha deve ter pelo menos 6 caracteres.");
        u.salt = crypto.randomBytes(16).toString("hex");
        u.hash = await gerarHash(b.novaSenha, u.salt);
      }
      await redis("SET", "user:" + u.id, JSON.stringify(u));
      return sessao(u);
    }
    case "adminEntrar": {
      await limite(ip);
      if (!process.env.ADMIN_USER || !process.env.ADMIN_PASSWORD) throw falha(500, "Admin não configurado no servidor.");
      if (!igual(b.usuario || "", process.env.ADMIN_USER) || !igual(b.senha || "", process.env.ADMIN_PASSWORD)) throw falha(401, "Usuário ou senha incorretos.");
      return { token: assina({ adm: true, exp: Date.now() + 12 * 36e5 }) };
    }
    case "adminListar": {
      exigeAdmin(tok);
      const ids = await redis("SMEMBERS", "users");
      if (!ids.length) return { usuarios: [] };
      const raws = await redis("MGET", ...ids.map((i) => "user:" + i));
      const usuarios = raws.filter(Boolean).map((r) => JSON.parse(r)).map((u) => ({ id: u.id, nome: u.nome, criado: u.criado })).sort((a, c) => a.criado - c.criado);
      return { usuarios };
    }
    case "adminExcluir": {
      exigeAdmin(tok);
      const id = String(b.id || "");
      const raw = await redis("GET", "user:" + id);
      if (raw) await redis("DEL", "nome:" + JSON.parse(raw).chave, "user:" + id, "dados:" + id);
      await redis("SREM", "users", id);
      return { ok: true };
    }
    default: throw falha(400, "Ação inválida.");
  }
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ erro: "Método inválido." });
  if (!URL_ || !TOK_ || !SECRET) return res.status(500).json({ erro: "Servidor não configurado (faltam variáveis de ambiente)." });
  const tok = (req.headers.authorization || "").replace("Bearer ", "");
  const ip = (req.headers["x-forwarded-for"] || "x").split(",")[0].trim();
  try { res.status(200).json(await acoes(req.body || {}, tok, ip)); }
  catch (e) {
    if (e.http) return res.status(e.http).json({ erro: e.message });
    console.error(e); res.status(500).json({ erro: "Erro no servidor." });
  }
};
