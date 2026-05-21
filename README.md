# Privacy Guardian

Extensão Firefox (WebExtension) para detecção de ameaças à privacidade e rastreamento na navegação web.

Desenvolvida para o **Roteiro 3 — Segurança de Sistemas — Insper 2026**.

---

## Funcionalidades

| # | Recurso | Pontos |
|---|---------|--------|
| 1 | Conexões a domínios de terceira parte (tipo de recurso, detecção de trackers e cookie syncing) | 2,5 |
| 2 | Detecção de ameaças de hijacking: scripts externos suspeitos e redirecionamentos não autorizados | 1,0 |
| 3 | Armazenamento local: localStorage, sessionStorage e IndexedDB (chaves, tamanhos, domínios) | 2,5 |
| 4 | Cookies: classificação 1ª/3ª parte, sessão/persistente, supercookies (ETags, _ga, IDE…) | 1,0 |
| 5 | Browser fingerprinting: Canvas (`toDataURL`, `getImageData`), WebGL (`getParameter`, `WEBGL_debug_renderer_info`), AudioContext (`createOscillator`, `createDynamicsCompressor`) | 1,0 |
| 6 | **Privacy Score** com metodologia documentada | 2,0 |

---

## Metodologia do Privacy Score

O score vai de 0 a 100 e parte de 100 com as seguintes deduções:

| Condição | Dedução | Teto |
|----------|---------|------|
| Domínio terceiro único detectado | −1 por domínio | −15 |
| Domínio tracker conhecido (Google Ads, Meta, Criteo…) | −3 por domínio | −15 |
| Requisição com parâmetros de cookie sync (uid, uuid…) | −3 por requisição | −9 |
| Cookie de terceira parte | −2 por cookie | −10 |
| Supercookie (_ga, _fbp, IDE, NID…) | −5 por cookie | −10 |
| Canvas fingerprinting detectado | −10 | — |
| WebGL fingerprinting detectado | −10 | — |
| AudioContext fingerprinting detectado | −10 | — |
| Script externo suspeito carregado na página | −5 por script | −15 |
| Redirecionamento para domínio diferente | −8 por redirect | −16 |
| localStorage com ≥ 5 itens | −1 a cada 5 itens | −5 |

**Faixas de classificação:**
- 🟢 80–100 → Excelente
- 🟡 60–79 → Bom
- 🟠 40–59 → Moderado
- 🔴 20–39 → Ruim
- ⛔ 0–19 → Crítico

A metodologia combina vetores de rastreamento passivo (fingerprinting), rastreamento ativo (cookies e storage) e ameaças de integridade da navegação (hijacking), com pesos maiores para técnicas persistentes e difíceis de mitigar.

---

## Requisitos

- **Firefox 109+** (recomendado: versão estável mais recente)
- Nenhuma dependência externa — extensão 100 % vanilla JS

---

## Instalação (modo desenvolvedor)

1. Clone ou baixe este repositório.

2. Abra o Firefox e acesse:
   ```
   about:debugging#/runtime/this-firefox
   ```

3. Clique em **"Carregar extensão temporária…"**.

4. Navegue até a pasta `privacy-guardian/` e selecione o arquivo `manifest.json`.

5. A extensão será carregada e o ícone 🛡 aparecerá na barra de ferramentas.

> **Nota:** extensões carregadas temporariamente são removidas ao fechar o Firefox. Para instalação permanente, empacote e assine via [addons.mozilla.org](https://addons.mozilla.org).

---

## Uso

1. Navegue para qualquer site HTTP/HTTPS.
2. Clique no ícone **Privacy Guardian** na barra de ferramentas.
3. O popup exibe o **Privacy Score** da página atual e cinco abas:
   - **Requisições** — todos os domínios de terceiros contactados, tipo de recurso e se é tracker
   - **Cookies** — lista completa com classificação 1ª/3ª parte, sessão/persistente e supercookies
   - **Storage** — itens de localStorage, sessionStorage e bancos IndexedDB
   - **Fingerprint** — tentativas de Canvas, WebGL e AudioContext fingerprinting
   - **Hijacking** — scripts externos suspeitos e redirecionamentos entre domínios

---

## Estrutura do projeto

```
privacy-guardian/
├── manifest.json          # Manifesto WebExtension (v2) com data_collection_permissions
├── background.js          # Service worker: monitora webRequest, cookies, gerencia estado por aba
├── content_script.js      # Script de conteúdo: coleta storage, detecta scripts, injeta detector
├── injected.js            # Script no contexto da página: intercepta APIs de fingerprinting
├── popup/
│   ├── popup.html         # Interface do popup
│   ├── popup.js           # Lógica do popup e cálculo do Privacy Score
│   └── popup.css          # Estilo visual
├── icons/
│   └── icon.svg           # Ícone da extensão
└── README.md              # Este arquivo
```

---

## Arquitetura

```
Página Web
  ↓ <script src="injected.js">   (contexto da página)
injected.js  ──postMessage──→  content_script.js  ──sendMessage──→  background.js
                                     ↓ (storage, scripts)                ↓ (webRequest, cookies, estado)
                                                                    tabData[tabId]
                                                                         ↑
                                                                    popup.js (GET_TAB_DATA)
```

- O `injected.js` precisa rodar no contexto da página (não no sandbox do content script) para poder sobrescrever protótipos nativos como `HTMLCanvasElement.prototype.toDataURL`.
- O `background.js` usa `browser.webRequest.onCompleted` para capturar requisições e `browser.cookies.getAll` para listar todos os cookies de uma URL após o carregamento.
- Dados são armazenados em memória por aba (`tabData`) e limpos quando a aba é fechada.

---

## Privacidade da própria extensão

Esta extensão **não coleta, transmite ou armazena dados em nenhum servidor externo**. Toda análise é feita localmente no navegador. O campo `data_collection_permissions: { collects_user_data: false }` no manifesto confirma isso formalmente, conforme exigência da Mozilla (nov 2025).
