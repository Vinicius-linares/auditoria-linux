"use strict";
// Painel da central de auditoria. Sem dependências externas.

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const estado = { resumo: null, ultimoIdAtividade: null, sessao: null, visao: "digitados", visaoAt: "digitados", linhasAt: [],
  novosEmCima: lerOrdem(), aba: "atividade" };

// Ícones em traço (24x24), desenhados aqui para não depender de nada de fora.
const ICONES = {
  escudo: '<path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.6-7.5 10-4.3-1.4-7.5-5.4-7.5-10V6L12 3z"/><path d="M9 12l2 2 4-4"/>',
  atividade: '<polyline points="3 12 7 12 10 5 14 19 17 12 21 12"/>',
  pessoas: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.6 3.3-5.6 6.5-5.6s5.7 2 6.5 5.6"/><path d="M16 4.6a3.5 3.5 0 010 6.8"/><path d="M18.2 14.8c1.8.8 2.9 2.5 3.3 5.2"/>',
  sino: '<path d="M6 16v-5a6 6 0 0112 0v5l1.5 2h-15L6 16z"/><path d="M10 21h4"/>',
  servidor: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><line x1="7" y1="7.5" x2="7.01" y2="7.5"/><line x1="7" y1="16.5" x2="7.01" y2="16.5"/>',
  sair: '<path d="M15 4h3a2 2 0 012 2v12a2 2 0 01-2 2h-3"/><polyline points="10 8 6 12 10 16"/><line x1="6" y1="12" x2="16" y2="12"/>',
  recarregar: '<path d="M20 12a8 8 0 11-2.4-5.7"/><polyline points="20 4 20 9 15 9"/>',
  lupa: '<circle cx="11" cy="11" r="7"/><line x1="16.5" y1="16.5" x2="21" y2="21"/>',
  terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><polyline points="7 9 10 12 7 15"/><line x1="12" y1="15" x2="17" y2="15"/>',
  engrenagem: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.6 1.6 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.6 1.6 0 00-2.7 1.1V21a2 2 0 11-4 0v-.1a1.6 1.6 0 00-2.6-1.2l-.1.1a2 2 0 11-2.8-2.8l.1-.1A1.6 1.6 0 003 14.2H3a2 2 0 110-4h.1a1.6 1.6 0 001.2-2.6l-.1-.1a2 2 0 112.8-2.8l.1.1A1.6 1.6 0 009.8 4V3a2 2 0 114 0v.1a1.6 1.6 0 002.6 1.2l.1-.1a2 2 0 112.8 2.8l-.1.1a1.6 1.6 0 001.1 2.7H21a2 2 0 110 4h-.1a1.6 1.6 0 00-1.5 1.2z"/>',
  lista: '<line x1="9" y1="6" x2="20" y2="6"/><line x1="9" y1="12" x2="20" y2="12"/><line x1="9" y1="18" x2="20" y2="18"/><line x1="4.5" y1="6" x2="4.51" y2="6"/><line x1="4.5" y1="12" x2="4.51" y2="12"/><line x1="4.5" y1="18" x2="4.51" y2="18"/>',
  cadeado: '<rect x="4.5" y="10.5" width="15" height="10" rx="2"/><path d="M8 10.5V7.5a4 4 0 018 0v3"/>',
  voltar: '<line x1="19" y1="12" x2="5" y2="12"/><polyline points="11 6 5 12 11 18"/>',
  baixar: '<path d="M12 4v11"/><polyline points="7 10 12 15 17 10"/><path d="M4 19h16"/>',
  coroa: '<path d="M4 17l-1-9 5 4 4-7 4 7 5-4-1 9H4z"/><line x1="4" y1="20" x2="20" y2="20"/>',
  aviso: '<path d="M12 3.5l9.5 17h-19L12 3.5z"/><line x1="12" y1="10" x2="12" y2="14"/><line x1="12" y1="17.3" x2="12.01" y2="17.3"/>',
  ok: '<circle cx="12" cy="12" r="9"/><path d="M8 12.5l2.7 2.7L16 10"/>',
  usuario: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1-4.2 4.2-6.5 8-6.5s7 2.3 8 6.5"/>',
  olho: '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  olho_fechado: '<path d="M10.6 5.1A10 10 0 0112 5c6.4 0 10 7 10 7a17 17 0 01-3 3.9M6.6 6.6C3.7 8.4 2 12 2 12s3.6 7 10 7a9.6 9.6 0 005.4-1.6"/><path d="M9.9 9.9a3 3 0 004.2 4.2"/><line x1="3" y1="3" x2="21" y2="21"/>',
  seta: '<polyline points="9 6 15 12 9 18"/>',
  codigo: '<polyline points="8 7 3 12 8 17"/><polyline points="16 7 21 12 16 17"/><line x1="13.5" y1="5" x2="10.5" y2="19"/>',
};
function ic(nome) {
  return `<svg class="ic" viewBox="0 0 24 24" aria-hidden="true">${ICONES[nome] || ""}</svg>`;
}
function preencherIcones(raiz = document) {
  for (const i of $$("i[data-ic]", raiz)) if (!i.firstChild) i.innerHTML = ic(i.dataset.ic);
}
function marcarAtualizado() {
  const d = new Date(), p = n => String(n).padStart(2, "0");
  $("#atualizado-em").textContent = `Atualizado às ${p(d.getHours())}:${p(d.getMinutes())}`;
}

const TITULOS = {
  atividade: ["Atividade", "O que aconteceu nos servidores, com o que foi digitado separado do que rodou sozinho."],
  sessoes: ["Sessões", "Cada login num servidor, com quanto foi feito como root e quantos alertas houve."],
  sessao: ["Investigação de sessão", "Tudo o que aconteceu num login, do começo ao fim."],
  alertas: ["Alertas", "Tentativas de mexer na auditoria, contas, elevação para root e servidores sem contato."],
  servidores: ["Servidores", "Saúde dos agentes e da cadeia de eventos de cada servidor."],
};

// Ordem das linhas no terminal: mais novos em cima (padrão) ou na ordem em que foram digitados.
function lerOrdem() { try { return localStorage.getItem("auditoria.ordem") !== "terminal"; } catch (_) { return true; } }
function ordenar(execs) { return estado.novosEmCima ? [...execs].reverse() : execs; }   // recebe do mais antigo ao mais novo
function botaoOrdem() {
  return `<button type="button" class="ordem-btn" title="Clique para inverter a ordem">${estado.novosEmCima ? "↑ mais novos em cima" : "↓ mais antigos em cima"}</button>`;
}

const ROTULOS = {
  exec: "comando", teclas: "digitou", sudo: "sudo", privilegio: "virou outro usuário",
  privilegio_fim: "voltou", autenticacao: "autenticação", login: "login", sessao_inicio: "sessão aberta",
  sessao_fim: "sessão fechada", arquivo: "arquivo", syscall: "syscall", config_auditoria: "config. auditoria",
  daemon_auditoria: "auditd", anomalia: "anomalia", conta: "conta", servico: "serviço", agente: "agente", sistema: "sistema",
};
// A central marca cada comando como "digitado" (o usuário teclou), "automatico" (.bashrc, motd,
// filho de um script ou programa) ou "sistema" (sem login: serviços, timers, o próprio agente).
function origemCmd(e) { return ("origem_cmd" in e) ? e.origem_cmd : e.origem; }
function ehAutomatico(e) { const o = origemCmd(e); return e.tipo === "exec" && !!o && o !== "digitado"; }
function viaDe(e) {
  const o = origemCmd(e);
  if (o === "sistema") return "sistema";
  if (!e.via) return "automático";
  return e.via === "login" ? "no login (.bashrc/motd)" : `via ${e.via}`;
}

function esc(t) {
  return String(t ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function quando(ts) {
  if (!ts) return "-";
  const d = new Date(ts * 1000);
  const p = n => String(n).padStart(2, "0");
  return `${p(d.getDate())}/${p(d.getMonth() + 1)} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function haQuanto(s) {
  if (s == null) return "nunca";
  if (s < 60) return `há ${s}s`;
  if (s < 3600) return `há ${Math.round(s / 60)} min`;
  if (s < 86400) return `há ${Math.round(s / 3600)} h`;
  return `há ${Math.round(s / 86400)} dias`;
}
function hora(ts) {
  if (!ts) return "";
  const d = new Date(ts * 1000), p = n => String(n).padStart(2, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
function paraEpoch(v) { return v ? String(new Date(v).getTime() / 1000) : ""; }

async function api(caminho, opcoes = {}) {
  const r = await fetch(caminho, { credentials: "same-origin", ...opcoes,
    headers: { "Content-Type": "application/json", "X-Requested-With": "painel", ...(opcoes.headers || {}) } });
  if (r.status === 401 && !caminho.endsWith("/login")) { mostrarLogin(); throw new Error("login"); }
  const d = await r.json();
  if (!r.ok) throw new Error(d.erro || r.statusText);
  return d;
}

function mostrarLogin() { $("#app").classList.add("oculto"); $("#tela-login").classList.remove("oculto"); }

async function entrar(ev) {
  ev.preventDefault();
  const f = new FormData(ev.target);
  try {
    await api("/api/v1/login", { method: "POST", body: JSON.stringify({ usuario: f.get("usuario"), senha: f.get("senha") }) });
    $("#erro-login").textContent = "";
    iniciar();
  } catch (e) { $("#erro-login").textContent = e.message; }
}

function como(e) {
  const efetivo = e.tipo === "exec" ? e.usuario_efetivo : e.usuario_real;
  if (!efetivo) return "";
  const elevado = efetivo === "root" && e.usuario && e.usuario !== "root" && e.usuario !== "unset";
  const outro = efetivo !== e.usuario && !elevado && e.usuario !== "unset";
  return `<span class="como ${elevado ? "root" : outro ? "outro" : ""}">${esc(efetivo)}</span>`;
}
function linkSessao(e) {
  if (e.ses == null || e.ses === 4294967295) return "";
  return `<a href="#" class="link-sessao" data-host="${esc(e.host)}" data-ses="${e.ses}" data-boot="${esc(e.boot_id || "")}">#${e.ses}</a>`;
}
function rotuloTipo(e) {
  const falha = e.sucesso === 0 || e.sucesso === false;
  return `<span class="tipo t-${esc(e.tipo)} ${falha ? "falha" : ""}">${esc(ROTULOS[e.tipo] || e.tipo)}${falha ? " ✗" : ""}</span>`;
}

// ---------------- resumo e filtros ----------------
async function carregarResumo() {
  const r = await api("/api/v1/resumo");
  estado.resumo = r;
  const num = n => Number(n || 0).toLocaleString("pt-BR");
  const kpi = (icone, cor, valor, rotulo) =>
    `<span class="kpi-icone ${cor}">${ic(icone)}</span><div><b>${num(valor)}</b><span class="rotulo">${rotulo}</span></div>`;
  $("#resumo").innerHTML = `
    <div class="kpi">${kpi("servidor", "c-azul", r.hosts, "servidores")}</div>
    <div class="kpi">${kpi("atividade", "c-roxo", r.eventos_24h, "eventos nas últimas 24 h")}</div>
    <div class="kpi">${kpi("coroa", "c-laranja", r.comandos_root_24h, "comandos como root (24 h)")}</div>
    <button type="button" class="kpi ${r.alertas_pendentes ? "alerta" : ""}" data-ir="alertas" title="Ver alertas">
      ${kpi(r.alertas_pendentes ? "aviso" : "ok", r.alertas_pendentes ? "c-vermelho" : "c-verde", r.alertas_pendentes, "alertas graves pendentes")}</button>`;
  marcarAtualizado();
  const n = $("#n-alertas");
  n.textContent = r.alertas_pendentes;
  n.classList.toggle("oculto", !r.alertas_pendentes);
  for (const s of $$(".sel-host")) {
    const v = s.value;
    s.innerHTML = `<option value="">Todos</option>` + r.servidores.map(h => `<option>${esc(h)}</option>`).join("");
    s.value = v;
  }
  for (const s of $$(".sel-usuario")) {
    const v = s.value;
    s.innerHTML = `<option value="">Todos</option>` + r.usuarios.map(u => `<option>${esc(u)}</option>`).join("");
    s.value = v;
  }
  const sr = $("#sel-regra"), vr = sr.value;
  sr.innerHTML = `<option value="">Todos</option>` + (r.regras_alerta || []).map(x =>
    `<option value="${esc(x)}">${esc(NOMES_REGRA[x] || x.replaceAll("_", " "))}</option>`).join("");
  sr.value = vr;
}

function filtros(form) {
  const f = new FormData(form), q = new URLSearchParams();
  for (const [k, v] of f.entries()) {
    if (!v) continue;
    q.set(k, (k === "desde" || k === "ate") ? paraEpoch(v) : v);
  }
  return q;
}
function marcaAuto(e) {
  return ehAutomatico(e) ? `<span class="via" title="Não foi digitado">${esc(viaDe(e))}</span>` : "";
}

// ---------------- atividade ----------------
const EXPLICA_AT = {
  digitados: "O que cada pessoa digitou no terminal, agrupado por sessão. Linhas em vermelho rodaram como root; ⚠ marca comandos perigosos (rm -rf, chmod 777, userdel, firewall...).",
  sistema: "Comandos que ninguém digitou: .bashrc e motd no login, filhos de scripts e programas, cron, serviços e o próprio agente.",
  eventos: "Logins, sudo/su, arquivos vigiados, contas, serviços e teclas gravadas pelo TTY.",
};

// Um bloco de terminal: cada comando numa linha, com hora, prompt (usuário@servidor:pasta) e o comando.
function linhasTerminal(execs, host) {
  return execs.map(e => {
    // o prompt mostra o dono do shell (usuário real); o vermelho marca o que rodou com poder de root,
    // como o próprio "sudo -i" digitado pelo usuário comum
    const quem = e.usuario_real || e.usuario_efetivo || e.usuario || "?";
    const root = (e.usuario_efetivo || quem) === "root";
    const falha = e.sucesso === 0 || e.sucesso === false;
    const pg = e.perigo;
    return `<div class="t-linha${root ? " root" : ""}${falha ? " falha" : ""}${pg ? " perigo-" + esc(pg.nivel) : ""}" title="${esc(quando(e.ts))}${falha ? " · terminou com erro" : ""}">` +
      `<span class="t-hora">${hora(e.ts)}</span>` +
      `<span class="t-prompt">${esc(quem)}@${esc((host || e.host || "").split(".")[0])}:${esc(e.cwd || "?")}${quem === "root" ? "#" : "$"}</span> ` +
      `<span class="t-cmd">${esc(e.cmd)}</span>${falha ? `<span class="t-erro">✗</span>` : ""}${seloPerigo(pg)}</div>`;
  }).join("");
}

function seloPerigo(pg) {
  if (!pg) return "";
  return `<span class="selo-perigo p-${esc(pg.nivel)}" title="${pg.nivel === "alto" ? "Perigoso" : "Atenção"}">⚠ ${esc(pg.motivo)}</span>`;
}

function desenharDigitados(linhas) {
  const grupos = new Map();
  for (const e of linhas) {
    const k = `${e.host}|${e.boot_id || ""}|${e.ses}`;
    if (!grupos.has(k)) grupos.set(k, []);
    grupos.get(k).push(e);
  }
  const html = [...grupos.values()].map(g => {
    const execs = [...g].reverse();          // a API devolve do mais novo para o mais antigo
    const p = execs[0], u = execs[execs.length - 1];
    const login = p.usuario && p.usuario !== "unset" ? p.usuario : "?";
    const nRoot = execs.filter(e => e.usuario_efetivo === "root" && login !== "root").length;
    const nPerigo = execs.filter(e => e.perigo).length;
    return `<div class="terminal">
      <div class="term-cab">
        <span><b>${esc(login)}</b> em <b>${esc(p.host)}</b> · ${quando(p.ts)} até ${hora(u.ts)} · ${execs.length} comando(s)${nRoot ? ` · <span class="como root">${nRoot} como root</span>` : ""}${nPerigo ? ` · <span class="selo-perigo p-alto">⚠ ${nPerigo} perigoso(s)</span>` : ""}</span>
        <span class="term-acoes">${botaoOrdem()}${linkSessao(p) ? `<a href="#" class="link-sessao abrir" data-host="${esc(p.host)}" data-ses="${p.ses}" data-boot="${esc(p.boot_id || "")}">abrir sessão #${p.ses}</a>` : ""}</span>
      </div>
      <div class="t-corpo">${linhasTerminal(ordenar(execs), p.host)}</div></div>`;
  }).join("");
  $("#r-digitados").innerHTML = html || `<p class="vazio cartao">Nenhum comando digitado com esses filtros.</p>`;
}

function origemRotulo(e) {
  const o = origemCmd(e);
  return `<span class="origem o-${esc(o || "auto")}">${esc(o === "sistema" ? "sistema" : "automático")}</span>` +
    (o !== "sistema" && e.via ? ` <span class="sutil">${esc(e.via === "login" ? "no login" : "via " + e.via)}</span>` : "");
}

function trocarVisaoAtividade(v) {
  estado.visaoAt = v;
  for (const b of $$("#visoes-atividade button")) b.classList.toggle("ativa", b.dataset.visaoAt === v);
  for (const l of $$(".so-eventos")) l.classList.toggle("oculto", v !== "eventos");
  $("#explica-atividade").textContent = EXPLICA_AT[v];
  $("#r-digitados").classList.toggle("oculto", v !== "digitados");
  $("#tab-sistema").classList.toggle("oculto", v !== "sistema");
  $("#tab-eventos").classList.toggle("oculto", v !== "eventos");
  buscarAtividade();
}

async function buscarAtividade(mais = false) {
  const v = estado.visaoAt;
  const q = filtros($("#f-atividade"));
  if (v === "digitados") { q.set("tipo", "exec"); q.set("origem", "digitado"); }
  else if (v === "sistema") { q.set("tipo", "exec"); q.set("origem", "automatico,sistema"); }
  q.set("limite", "300");
  if (mais && estado.ultimoIdAtividade) q.set("antes_id", estado.ultimoIdAtividade);
  const linhas = await api("/api/v1/eventos?" + q);
  estado.linhasAt = (mais ? estado.linhasAt : []).concat(linhas);
  estado.ultimoIdAtividade = linhas.length ? Math.min(...linhas.map(l => l.id)) : null;
  $("#mais-atividade").classList.toggle("oculto", linhas.length < 300);
  const todas = estado.linhasAt;
  if (v === "digitados") return desenharDigitados(todas);
  if (v === "sistema") {
    $("#t-sistema").innerHTML = todas.map(e => `<tr>
      <td class="nowrap">${quando(e.ts)}</td><td class="nowrap">${esc(e.host)}</td><td class="nowrap">${origemRotulo(e)}</td>
      <td>${esc(e.usuario === "unset" ? "(sistema)" : e.usuario)}</td><td>${como(e)}</td>
      <td class="cmd" title="${esc(e.cwd || "")}">${esc(e.cmd)}${seloPerigo(e.perigo)}</td><td>${linkSessao(e)}</td></tr>`).join("")
      || `<tr><td colspan="7" class="vazio">Nada encontrado com esses filtros.</td></tr>`;
    return;
  }
  $("#t-atividade").innerHTML = todas.map(e => `<tr>
      <td class="nowrap">${quando(e.ts)}</td><td class="nowrap">${esc(e.host)}</td><td>${esc(e.usuario === "unset" ? "(sistema)" : e.usuario)}</td><td>${como(e)}</td>
      <td>${rotuloTipo(e)}</td><td class="cmd" title="${esc(e.cwd || "")}">${esc(e.cmd)}${seloPerigo(e.perigo)}</td><td>${linkSessao(e)}</td></tr>`).join("")
    || `<tr><td colspan="7" class="vazio">Nada encontrado com esses filtros.</td></tr>`;
}

// ---------------- sessões ----------------
async function buscarSessoes() {
  const q = filtros($("#f-sessoes"));
  const linhas = await api("/api/v1/sessoes?" + q);
  $("#t-sessoes").innerHTML = linhas.map(s => `<tr class="clicavel link-sessao" data-host="${esc(s.host)}" data-ses="${s.ses}" data-boot="${esc(s.boot_id || "")}">
      <td class="nowrap">${quando(s.inicio)}</td><td class="nowrap">${s.encerrada ? quando(s.fim) : "<i>aberta?</i>"}</td>
      <td>${esc(s.host)}</td><td>#${s.ses}</td><td>${esc(s.usuario)}</td><td>${esc(s.origem || "local")}</td>
      <td>${s.digitados ?? s.processos} <span class="sutil">/ ${s.processos}</span></td><td>${s.como_root ? `<span class="como root">${s.como_root}</span>` : "0"}</td>
      <td>${s.elevacoes}</td><td>${s.alertas ? `<span class="sev sev-alta">${s.alertas}</span>` : ""}</td></tr>`).join("")
    || `<tr><td colspan="10" class="vazio">Nenhuma sessão.</td></tr>`;
}

async function abrirSessao(host, ses, boot) {
  const q = new URLSearchParams({ host, ses });
  if (boot) q.set("boot", boot);
  estado.sessao = await api("/api/v1/sessao?" + q);
  trocarAba("sessao");
  desenharSessao();
}


// Arquivo para guardar como evidência: HTML (ler e imprimir em PDF) ou JSON (dados originais e hashes)
function linkExportar(s, formato, texto) {
  const q = new URLSearchParams({ host: s.host, ses: s.ses, boot: s.boot_id || "", formato });
  return `<a class="${formato === "html" ? "botao" : "discreto"}" href="/api/v1/sessao/exportar?${q}" download
    title="${formato === "html" ? "Comandos, teclas, alertas, linha do tempo e conferência de integridade" : "Eventos originais com a cadeia de hashes"}">${ic("baixar")}${esc(texto)}</a>`;
}

function desenharSessao() {
  const s = estado.sessao, evs = s.eventos;
  const usuario = (evs.find(e => e.usuario && e.usuario !== "unset") || {}).usuario || "?";
  const origem = (evs.find(e => e.origem) || {}).origem || "local";
  const contas = [...new Set(evs.filter(e => e.tipo === "privilegio").map(e => `${e.programa} → ${e.conta_destino}`))];
  const digitados = evs.filter(e => e.tipo === "exec" && !ehAutomatico(e));
  const root = digitados.filter(e => e.usuario_efetivo === "root" && usuario !== "root").length;
  const autos = evs.filter(ehAutomatico).length;
  $("#sessao-cab").innerHTML = `
    <div class="sessao-topo">
      <h2>Sessão #${s.ses} de <b>${esc(usuario)}</b> em <b>${esc(s.host)}</b></h2>
      <span class="exportar">${linkExportar(s, "html", "Exportar investigação")}${linkExportar(s, "json", "JSON")}</span>
    </div>
    <div class="fatos">
      <div><span>Início</span>${quando(evs[0]?.ts)}</div>
      <div><span>Última atividade</span>${quando(evs[evs.length - 1]?.ts)}</div>
      <div><span>Origem</span>${esc(origem)}</div>
      <div><span>Comandos digitados</span>${digitados.length} <span class="sutil">(+${autos} automáticos)</span></div>
      <div><span>Digitados como root</span>${root}</div>
      <div><span>Comandos perigosos</span>${evs.filter(e => e.perigo).length ? `<span class="selo-perigo p-alto">⚠ ${evs.filter(e => e.perigo).length}</span>` : "0"}</div>
      <div><span>Trocas de usuário</span>${esc(contas.join(", ") || "nenhuma")}</div>
      <div><span>Boot</span>${esc((s.boot_id || "").slice(0, 8))}</div>
    </div>`;
  $("#sessao-alertas").innerHTML = s.alertas.filter(a => a.severidade !== "info").map(a =>
    `<div class="faixa sev-${esc(a.severidade)}">${quando(a.ts)} · ${esc(a.titulo)}</div>`).join("");
  const corpo = $("#sessao-corpo");
  if (estado.visao === "digitados") {
    corpo.innerHTML = digitados.length
      ? `<div class="terminal"><div class="term-cab"><span>${digitados.length} comando(s) digitado(s) por <b>${esc(usuario)}</b>. Linhas em vermelho rodaram como root.</span>${botaoOrdem()}</div>
         <div class="t-corpo">${linhasTerminal(ordenar(digitados), s.host)}</div></div>`
      : `<p class="vazio cartao">Nenhum comando digitado nesta sessão.</p>`;
  } else if (estado.visao === "sistema") {
    const as = evs.filter(ehAutomatico);
    corpo.innerHTML = as.length ? `<table class="dados"><thead><tr><th>Quando</th><th>Origem</th><th>Como</th><th>Comando</th></tr></thead><tbody>` +
      as.map(e => `<tr><td class="nowrap">${quando(e.ts)}</td><td class="nowrap">${origemRotulo(e)}</td><td>${como(e)}</td>
        <td class="cmd" title="${esc(e.cwd || "")}">${esc(e.cmd)}${seloPerigo(e.perigo)}</td></tr>`).join("") + `</tbody></table>`
      : `<p class="vazio cartao">Nenhum comando automático ou do sistema nesta sessão.</p>`;
  } else if (estado.visao === "teclas") {
    const blocos = evs.filter(e => e.tipo === "teclas");
    corpo.innerHTML = blocos.map(e => `<div class="terminal">
        <div class="term-cab">${quando(e.ts)} · digitado como <b>${esc(e.usuario_real)}</b> no ${esc(e.comm || "")}${e.tty ? " (" + esc(e.tty) + ")" : ""}</div>
        <pre>${esc(e.teclas).split("\n").filter(Boolean).map(l => `<span class="prompt">${e.usuario_real === "root" ? "#" : "$"}</span> ${l}`).join("\n")}</pre></div>`).join("")
      || `<p class="vazio">Nada digitado registrado. Ative o pam_tty_audit (veja o README). As teclas chegam quando o shell termina ou o buffer enche.</p>`;
  } else if (estado.visao === "arvore") {
    corpo.innerHTML = arvore(evs.filter(e => e.tipo === "exec"));
  } else {
    corpo.innerHTML = `<table class="dados linha-tempo"><tbody>` + evs.map(e => {
      if (e.tipo === "teclas") {
        return `<tr class="l-teclas"><td class="nowrap">${quando(e.ts)}</td><td>${rotuloTipo(e)}</td><td>${como(e)}</td>
          <td><pre>${esc(e.teclas)}</pre></td></tr>`;
      }
      return `<tr class="l-${esc(e.tipo)} ${ehAutomatico(e) ? "auto" : ""}"><td class="nowrap">${quando(e.ts)}</td><td>${rotuloTipo(e)}</td><td>${como(e)}</td>
        <td class="cmd" title="${esc(e.cwd || "")}">${esc(e.cmd)}${marcaAuto(e)}${e.cwd && e.tipo === "exec" && !ehAutomatico(e) ? `<span class="cwd">${esc(e.cwd)}</span>` : ""}</td></tr>`;
    }).join("") + `</tbody></table>`;
  }
}

function arvore(execs) {
  const porPid = new Map(), filhos = new Map();
  for (const e of execs) { porPid.set(e.pid, e); }
  const raizes = [];
  for (const e of execs) {
    if (porPid.has(e.ppid) && porPid.get(e.ppid) !== e) {
      if (!filhos.has(e.ppid)) filhos.set(e.ppid, []);
      filhos.get(e.ppid).push(e);
    } else raizes.push(e);
  }
  const no = (e, vistos) => {
    if (vistos.has(e)) return "";
    vistos.add(e);
    const fs = filhos.get(e.pid) || [];
    return `<li class="${ehAutomatico(e) ? "auto" : ""}"><span class="nowrap sutil">${quando(e.ts)}</span> ${como(e)} <code>${esc(e.cmd)}</code>
      <span class="sutil">pid ${e.pid}</span>${fs.length ? `<ul>${fs.map(f => no(f, vistos)).join("")}</ul>` : ""}</li>`;
  };
  const vistos = new Set();
  return `<ul class="arvore">${raizes.map(r => no(r, vistos)).join("")}</ul>`;
}

// ---------------- alertas ----------------
const SEVERIDADES = { alta: "Alta", media: "Média", info: "Info" };
const NOMES_REGRA = {
  auditctl: "Mexeu nas regras (auditctl)", servico_auditoria: "Parou/reiniciou serviço da auditoria",
  matar_auditoria: "Tentou matar a auditoria", logs_auditoria: "Alterou logs da auditoria (comando)",
  arquivos_auditoria: "Alterou arquivos da auditoria", modulo_kernel: "Módulo do kernel", contas: "Contas e senhas",
  fora_da_sessao: "Processo fora da sessão", historico: "Apagou histórico", config_auditoria: "Configuração do auditd",
  auditd_parou: "auditd parou", anomalia: "Anomalia", virou_root: "Virou root", sudo: "Usou sudo",
  sem_contato: "Servidor sem contato", lacuna: "Eventos faltando", cadeia_quebrada: "Cadeia de hash quebrada",
  regras_abaixo_do_esperado: "Regras abaixo do esperado", sem_regras: "Sem regras", reboot: "Reinício",
};
function filtrosAlertas() {
  const q = filtros($("#f-alertas"));
  const per = q.get("periodo");
  q.delete("periodo");
  if (per !== "custom") { q.delete("desde"); q.delete("ate"); }
  if (per && per !== "custom") q.set("desde", String(Date.now() / 1000 - Number(per)));
  const sit = q.get("situacao");
  q.delete("situacao");
  if (sit) q.set(sit, "1");
  return q;
}
async function buscarAlertas() {
  const q = filtrosAlertas();
  const linhas = await api("/api/v1/alertas?" + q);
  estado.alertas = linhas;
  const pend = linhas.filter(a => !a.reconhecido);
  $("#al-total").textContent = `${linhas.length} alerta(s)${linhas.length >= 300 ? " (mostrando os 300 mais recentes)" : ""}`;
  const bl = $("#reconhecer-lista");
  bl.classList.toggle("oculto", !pend.length);
  bl.textContent = `Reconhecer os ${pend.length} desta lista`;
  $("#t-alertas").innerHTML = linhas.map(a => `<tr class="${a.reconhecido ? "reconhecido" : ""}">
      <td class="nowrap">${quando(a.ts)}</td><td><span class="sev sev-${esc(a.severidade)}">${esc(SEVERIDADES[a.severidade] || a.severidade)}</span></td>
      <td class="nowrap">${esc(a.host || "")}</td><td>${esc(a.usuario === "unset" ? "(sistema)" : (a.usuario || ""))}</td>
      <td>${esc(a.titulo)} ${a.ses != null && a.ses !== 4294967295 ? `<a href="#" class="link-sessao" data-host="${esc(a.host)}" data-ses="${a.ses}" data-boot="${esc(a.boot_id || "")}">ver sessão</a>` : ""}
        ${a.reconhecido ? `<span class="visto">visto${a.reconhecido_por ? " por " + esc(a.reconhecido_por) : ""}${a.reconhecido_em ? " em " + quando(a.reconhecido_em) : ""}${a.nota ? " · " + esc(a.nota) : ""}</span>` : ""}</td>
      <td class="nowrap">${a.reconhecido
        ? `<button class="discreto reabrir" data-id="${a.id}">Reabrir</button>`
        : `<button class="discreto reconhecer" data-id="${a.id}">Reconhecer</button>
           <button class="discreto parecidos" data-regra="${esc(a.regra)}" data-host="${esc(a.host || "")}" title="Todos os pendentes deste tipo neste servidor">Parecidos</button>`}</td></tr>`).join("")
    || `<tr><td colspan="6" class="vazio">Nenhum alerta.</td></tr>`;
}
async function reconhecer(corpo, pergunta) {
  if (pergunta) {
    const nota = prompt(pergunta + "\n\nObservação (opcional):", "");
    if (nota === null) return;
    corpo.nota = nota || null;
  }
  const r = await api("/api/v1/alertas/reconhecer", { method: "POST", body: JSON.stringify(corpo) });
  $("#al-total").textContent = `${r.alterados} alerta(s) marcados como vistos.`;
  await buscarAlertas();
  carregarResumo();
}

// ---------------- servidores ----------------
async function carregarServidores() {
  const hs = await api("/api/v1/hosts");
  $("#lista-servidores").innerHTML = hs.map(h => {
    const a = (h.ultimo_pulso || {}).auditd || {};
    const ok = !h.condicoes.length;
    return `<div class="cartao servidor ${ok ? "" : "problema"}">
      <div class="servidor-cab"><h3>${ic("servidor")}${esc(h.nome)}</h3>
        <span class="estado ${ok ? "ok" : "mal"}">${ok ? "Saudável" : "Precisa de atenção"}</span></div>
      <div class="fatos">
        <div><span>Último contato</span>${haQuanto(h.sem_contato_s)}</div>
        <div><span>auditd</span>${a.ativo ? "rodando" : "<b class='ruim'>parado</b>"}</div>
        <div><span>Regras</span>${a.regras ?? "?"}${h.regras_referencia ? ` de ${h.regras_referencia} ${h.regras_esperadas ? "esperadas" : "(referência automática)"}` : ""}${a.imutavel ? " (travadas)" : ""}</div>
        <div><span>Eventos perdidos</span>${a.perdidos ?? "?"}</div>
        <div><span>Eventos guardados</span>${h.eventos}</div>
        <div><span>Último seq</span>${h.ultimo_seq}</div>
      </div>
      ${h.condicoes.length ? `<div class="condicoes">${h.condicoes.map(c => `<span class="sev sev-alta">${esc(c.replaceAll("_", " "))}</span>`).join("")}</div>` : ""}
      <div class="servidor-acoes">
        <button class="secundario verificar" data-host="${esc(h.nome)}">${ic("cadeado")}Verificar integridade</button>
        ${a.regras != null && a.regras !== h.regras_esperadas ? `<button class="discreto fixar-regras" data-host="${esc(h.nome)}" data-n="${a.regras}" title="Alerta quando o servidor ficar com menos regras que isso">Usar ${a.regras} regras como esperado</button>` : ""}
      </div>
    </div>`;
  }).join("") || `<p class="vazio cartao">Nenhum servidor cadastrado. Use <code>auditoria_central.py host-adicionar NOME</code>.</p>`;
}

async function verificar(host) {
  $("#verificacao").innerHTML = `<div class="cartao carregando"></div>`;
  const r = await api("/api/v1/verificar?" + new URLSearchParams({ host }));
  $("#verificacao").innerHTML = r.map(v => `<div class="cartao ${v.integro ? "" : "problema"}">
      <b>${esc(v.host)}</b> · época ${esc(v.epoca)} · ${v.eventos} eventos ·
      ${v.integro ? "<span class='bom'>cadeia íntegra</span>" : "<span class='ruim'>problemas encontrados</span>"}
      ${v.problemas.length ? `<ul>${v.problemas.map(p => `<li>${esc(p)}</li>`).join("")}</ul>` : ""}</div>`).join("");
}

// ---------------- navegação ----------------
function trocarAba(nome) {
  estado.aba = nome;
  for (const s of $$(".aba")) s.classList.add("oculto");
  $(`#aba-${nome}`).classList.remove("oculto");
  const menu = nome === "sessao" ? "sessoes" : nome;      // a sessão aberta fica dentro de "Sessões"
  for (const b of $$("nav button")) b.classList.toggle("ativa", b.dataset.aba === menu);
  const [t, sub] = TITULOS[nome] || [nome, ""];
  $("#titulo-pagina").textContent = t;
  $("#sub-pagina").textContent = sub;
  document.title = `${t} · Auditoria Linux`;
  window.scrollTo(0, 0);
}

const BUSCAS = { atividade: () => buscarAtividade(), sessoes: () => buscarSessoes(), alertas: () => buscarAlertas(), servidores: () => carregarServidores() };
async function recarregar() {
  const b = $("#atualizar");
  b.disabled = true;
  try {
    const s = estado.sessao;
    await Promise.all([carregarResumo(),
      estado.aba === "sessao" && s ? abrirSessao(s.host, s.ses, s.boot_id) : (BUSCAS[estado.aba] || (() => null))()]);
  } finally { b.disabled = false; }
}

async function iniciar() {
  let eu;
  try {
    eu = await api("/api/v1/eu");
  } catch (e) { return; }
  const nome = (eu && eu.usuario) || "admin";
  $("#nome-usuario").textContent = nome;
  $("#avatar").textContent = nome.slice(0, 1);
  $("#tela-login").classList.add("oculto");
  $("#app").classList.remove("oculto");
  trocarAba("atividade");
  await carregarResumo();
  trocarVisaoAtividade(estado.visaoAt);
}

document.addEventListener("DOMContentLoaded", () => {
  preencherIcones();
  $("#form-login").addEventListener("submit", entrar);
  $("#atualizar").addEventListener("click", recarregar);
  $("#conexao-login").textContent = location.protocol === "https:" ? "conexão protegida por TLS" : "sem TLS: use só em laboratório";
  $(".ver-senha").addEventListener("click", e => {
    const campo = $("#form-login [name=senha]"), mostrar = campo.type === "password";
    campo.type = mostrar ? "text" : "password";
    const b = e.currentTarget;
    b.title = mostrar ? "Esconder senha" : "Mostrar senha";
    b.setAttribute("aria-label", b.title);
    b.innerHTML = `<i data-ic="${mostrar ? "olho_fechado" : "olho"}"></i>`;
    preencherIcones(b);
    campo.focus();
  });
  $("#sair").addEventListener("click", async () => { await api("/api/v1/logout", { method: "POST" }); mostrarLogin(); });
  for (const b of $$("nav button")) b.addEventListener("click", () => {
    trocarAba(b.dataset.aba);
    ({ atividade: buscarAtividade, sessoes: buscarSessoes, alertas: buscarAlertas, servidores: carregarServidores }[b.dataset.aba])();
    carregarResumo();
  });
  $("#f-atividade").addEventListener("submit", e => { e.preventDefault(); buscarAtividade(); });
  $("#mais-atividade").addEventListener("click", () => buscarAtividade(true));
  $("#f-sessoes").addEventListener("submit", e => { e.preventDefault(); buscarSessoes(); });
  $("#f-alertas").addEventListener("submit", e => { e.preventDefault(); buscarAlertas(); });
  $("#voltar").addEventListener("click", () => { trocarAba("sessoes"); buscarSessoes(); });
  for (const b of $$("#visoes-atividade button")) b.addEventListener("click", () => trocarVisaoAtividade(b.dataset.visaoAt));
  $("#al-periodo").addEventListener("change", e => {
    for (const l of $$(".al-datas")) l.classList.toggle("oculto", e.target.value !== "custom");
  });
  $("#reconhecer-lista").addEventListener("click", () => {
    const ids = (estado.alertas || []).filter(a => !a.reconhecido).map(a => a.id);
    if (ids.length) reconhecer({ ids }, `Marcar ${ids.length} alerta(s) como vistos?`);
  });
  for (const b of $$(".sub-abas button")) b.addEventListener("click", () => {
    estado.visao = b.dataset.visao;
    for (const x of $$(".sub-abas button")) x.classList.toggle("ativa", x === b);
    desenharSessao();
  });
  document.body.addEventListener("click", async e => {
    const ir = e.target.closest("[data-ir]");
    if (ir) { $(`nav [data-aba="${ir.dataset.ir}"]`).click(); return; }
    if (e.target.closest(".ordem-btn")) {
      estado.novosEmCima = !estado.novosEmCima;
      try { localStorage.setItem("auditoria.ordem", estado.novosEmCima ? "novos" : "terminal"); } catch (_) {}
      if (estado.sessao && !$("#sessao-corpo").closest(".oculto")) desenharSessao();
      if (estado.visaoAt === "digitados") desenharDigitados(estado.linhasAt);
      return;
    }
    const l = e.target.closest(".link-sessao");
    if (l) { e.preventDefault(); return abrirSessao(l.dataset.host, l.dataset.ses, l.dataset.boot); }
    const r = e.target.closest(".reconhecer");
    if (r) { await api(`/api/v1/alertas/${r.dataset.id}/reconhecer`, { method: "POST", body: "{}" }); buscarAlertas(); carregarResumo(); }
    const ra = e.target.closest(".reabrir");
    if (ra) { await api(`/api/v1/alertas/${ra.dataset.id}/reabrir`, { method: "POST", body: "{}" }); buscarAlertas(); carregarResumo(); }
    const pa = e.target.closest(".parecidos");
    if (pa) {
      const filtro = { regra: pa.dataset.regra };
      if (pa.dataset.host) filtro.host = pa.dataset.host;
      reconhecer({ filtro }, `Marcar como vistos todos os alertas pendentes "${NOMES_REGRA[pa.dataset.regra] || pa.dataset.regra}"${pa.dataset.host ? " de " + pa.dataset.host : ""}?`);
    }
    const fr = e.target.closest(".fixar-regras");
    if (fr && confirm(`Daqui em diante, alertar quando ${fr.dataset.host} ficar com menos de ${fr.dataset.n} regras?`)) {
      await api(`/api/v1/hosts/${encodeURIComponent(fr.dataset.host)}/regras-esperadas`, { method: "POST", body: JSON.stringify({ valor: Number(fr.dataset.n) }) });
      carregarServidores();
    }
    const v = e.target.closest(".verificar");
    if (v) verificar(v.dataset.host);
  });
  iniciar();
});
