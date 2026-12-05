// Renders the README's hand-drawn diagrams as standalone SVGs with roughjs and embedded OFL handwriting fonts.
import fs from 'node:fs';
import rough from 'roughjs/bundled/rough.esm.js';

const font = (f) => fs.readFileSync(new URL(f, import.meta.url)).toString('base64');
const kalam = font('./node_modules/@fontsource/kalam/files/kalam-latin-400-normal.woff2');
const kalamBold = font('./node_modules/@fontsource/kalam/files/kalam-latin-700-normal.woff2');
const caveat = font('./node_modules/@fontsource/caveat/files/caveat-latin-700-normal.woff2');

const logo = (f, type) => `data:${type};base64,${fs.readFileSync(new URL('./logos/' + f, import.meta.url)).toString('base64')}`;
const L = {
  spring: logo('springboot.svg', 'image/svg+xml'), spiffe: logo('spiffe-mark.png', 'image/png'),
  spire: logo('spire.svg', 'image/svg+xml'),
};

const C = {
  ink: '#1e1e1e', app: '#e7f5ff', code: '#fff9db', starter: '#d3f9d8', spire: '#e5dbff',
  peer: '#f1f3f5', note: '#fff3bf', core: '#e3fafc', dep: '#f8f9fa',
  blue: '#1971c2', green: '#2f9e44', orange: '#e8590c', violet: '#6741d9', red: '#c92a2a',
};

function canvas(width, height, seedBase) {
  const gen = rough.generator();
  const out = [];
  let seed = seedBase;
  const opts = (o = {}) => ({ seed: ++seed, roughness: 1.3, bowing: 1.2, stroke: C.ink, strokeWidth: 1.6, ...o });
  const paths = (d) => gen.toPaths(d).map((p) =>
    `<path d="${p.d}" stroke="${p.stroke}" stroke-width="${p.strokeWidth}" fill="${p.fill || 'none'}"${p.fill && p.fill !== 'none' ? '' : ''}/>`).join('');
  const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const api = {
    box(x, y, w, h, { fill, lines = [], title, dashed, size = 16, titleSize = 19, color = C.ink, fillStyle = 'solid', align = 'middle' } = {}) {
      const o = opts({ fill, fillStyle, fillWeight: 1.2, hachureGap: 7, stroke: color });
      if (dashed) o.strokeLineDash = [9, 7];
      out.push(paths(gen.rectangle(x, y, w, h, o)));
      const all = [...(title ? [{ t: title, title: true }] : []), ...lines.map((t) => ({ t }))];
      const lh = size * 1.35;
      const total = (title ? titleSize * 1.4 : 0) + lines.length * lh;
      let cy = y + h / 2 - total / 2 + (title ? titleSize : size);
      for (const l of all) {
        const tx = align === 'start' ? x + 16 : x + w / 2;
        if (l.title) {
          out.push(`<text x="${tx}" y="${cy}" text-anchor="${align}" class="b" font-size="${titleSize}" fill="${color}">${esc(l.t)}</text>`);
          cy += titleSize * 0.4 + lh;
        } else {
          out.push(`<text x="${tx}" y="${cy}" text-anchor="${align}" class="t" font-size="${size}">${esc(l.t)}</text>`);
          cy += lh;
        }
      }
    },
    frame(x, y, w, h, title, color, fill) {
      out.push(paths(gen.rectangle(x, y, w, h, opts({ stroke: color, strokeWidth: 2.2, strokeLineDash: [12, 8], fill, fillStyle: 'hachure', fillWeight: 0.6, hachureGap: 14 }))));
      out.push(`<text x="${x + 18}" y="${y + 34}" class="h" font-size="30" fill="${color}">${esc(title)}</text>`);
    },
    arrow(pts, { label, color = C.ink, dashed, lx, ly, anchor = 'middle', size = 16, both } = {}) {
      const o = opts({ stroke: color, strokeWidth: 2, roughness: 1.1 });
      if (dashed) o.strokeLineDash = [8, 6];
      out.push(paths(gen.linearPath(pts, o)));
      const head = (a, b) => {
        const ang = Math.atan2(b[1] - a[1], b[0] - a[0]);
        const L = 15;
        const p1 = [b[0] - L * Math.cos(ang - 0.45), b[1] - L * Math.sin(ang - 0.45)];
        const p2 = [b[0] - L * Math.cos(ang + 0.45), b[1] - L * Math.sin(ang + 0.45)];
        out.push(paths(gen.linearPath([p1, b, p2], opts({ stroke: color, strokeWidth: 2, roughness: 0.8 }))));
      };
      head(pts[pts.length - 2], pts[pts.length - 1]);
      if (both) head(pts[1], pts[0]);
      if (label) {
        const [x, y] = [lx ?? (pts[0][0] + pts[1][0]) / 2, ly ?? (pts[0][1] + pts[1][1]) / 2 - 8];
        const ls = Array.isArray(label) ? label : [label];
        ls.forEach((t, i) => out.push(`<text x="${x}" y="${y + i * size * 1.3}" text-anchor="${anchor}" class="t" font-size="${size}" fill="${color}">${esc(t)}</text>`));
      }
    },
    text(x, y, t, { size = 18, cls = 't', color = C.ink, anchor = 'start' } = {}) {
      (Array.isArray(t) ? t : [t]).forEach((s, i) =>
        out.push(`<text x="${x}" y="${y + i * size * 1.3}" text-anchor="${anchor}" class="${cls}" font-size="${size}" fill="${color}">${esc(s)}</text>`));
    },
    note(x, y, w, h, lines, rot = -2) {
      out.push(`<g transform="rotate(${rot} ${x + w / 2} ${y + h / 2})">`);
      out.push(paths(gen.rectangle(x, y, w, h, opts({ fill: C.note, fillStyle: 'solid', stroke: '#e67700' }))));
      lines.forEach((t, i) => out.push(`<text x="${x + 14}" y="${y + 30 + i * 24}" class="t" font-size="17">${esc(t)}</text>`));
      out.push('</g>');
    },
    logo(x, y, size, href) {
      out.push(`<image x="${x}" y="${y}" width="${size}" height="${size}" href="${href}" preserveAspectRatio="xMidYMid meet"/>`);
    },
    circle(x, y, d, label, color) {
      out.push(paths(gen.circle(x, y, d, opts({ fill: color, fillStyle: 'solid', stroke: color }))));
      out.push(`<text x="${x}" y="${y + 7}" text-anchor="middle" class="b" font-size="20" fill="#fff">${label}</text>`);
    },
    svg() {
      return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}">
<style>
@font-face{font-family:'Kalam';src:url(data:font/woff2;base64,${kalam}) format('woff2');font-weight:400}
@font-face{font-family:'Kalam';src:url(data:font/woff2;base64,${kalamBold}) format('woff2');font-weight:700}
@font-face{font-family:'Caveat';src:url(data:font/woff2;base64,${caveat}) format('woff2');font-weight:700}
.t{font-family:'Kalam',cursive;fill:${C.ink}}
.b{font-family:'Kalam',cursive;font-weight:700}
.h{font-family:'Caveat',cursive;font-weight:700}
path{stroke-linecap:round;stroke-linejoin:round}
</style>
<rect width="100%" height="100%" fill="#ffffff"/>
${out.join('\n')}
</svg>`;
    },
  };
  return api;
}

// ---------------------------------------------------------------- 1 · how an app gets its identity
{
  const d = canvas(1500, 1120, 100);
  d.text(750, 52, 'A Spring Boot app gets a SPIFFE identity — with zero identity code', { size: 40, cls: 'h', anchor: 'middle' });

  d.frame(40, 90, 620, 790, 'your Spring Boot application', C.blue, '#f3f9ff');
  d.box(70, 145, 560, 110, { fill: C.code, title: 'your code — no SPIFFE plumbing',
    lines: ['@GetMapping("/hello") hello(@SpiffePeer SpiffeId caller)', 'restClient.get().uri("https://orders:8443/api")…'] });
  d.box(70, 285, 270, 110, { fill: C.app, title: 'Tomcat / Netty', lines: ['server.ssl.bundle: spiffe', 'client-auth: need'] });
  d.box(360, 285, 270, 110, { fill: C.app, title: 'Spring Security', lines: ['resource server accepts', 'JWT-SVIDs (SpiffeJwtDecoder)'] });
  d.box(70, 415, 270, 95, { fill: C.app, title: 'RestClient / WebClient', lines: ['fromBundle("spiffe")', '+ Bearer JWT-SVID'] });
  d.box(360, 415, 270, 95, { fill: C.app, title: 'Actuator', lines: ['/actuator/health/spiffe', '/actuator/info'] });

  d.box(55, 560, 590, 300, { fill: C.starter, fillStyle: 'hachure', color: C.green });
  d.text(75, 595, 'spiffe-spring-boot-starter', { size: 30, cls: 'h', color: C.green });
  d.text(625, 595, 'auto-configured', { size: 17, color: C.green, anchor: 'end' });
  d.box(75, 615, 265, 105, { fill: '#ffffff', title: 'SpiffeIdentitySource', lines: ['finds the agent socket by itself', 'X.509-SVID + bundles, live'] });
  d.box(360, 615, 265, 105, { fill: '#ffffff', title: '"spiffe" SslBundle', lines: ['rotates in place', 'no restart, ever'] });
  d.box(75, 740, 265, 100, { fill: '#ffffff', title: 'JWT-SVID cache', lines: ['per audience, renews early', '+ validator'] });
  d.box(360, 740, 265, 100, { fill: '#ffffff', title: 'peer authorization', lines: ['allowed-ids → 403', '@SpiffePeer injection'] });
  for (const x of [205, 495]) d.arrow([[x, 512], [x, 556]], { color: C.green });

  d.text(1110, 110, 'any SPIFFE implementation', { size: 34, cls: 'h', anchor: 'middle', color: C.violet });

  d.box(780, 170, 430, 85, { fill: '#ffffff', title: 'SPIFFE Workload API', lines: ['unix socket, mounted into the pod'], color: C.violet });
  d.arrow([[648, 650], [720, 650], [720, 212], [776, 212]], { color: C.violet });
  d.text(732, 612, ['Workload API', '(auto-detected)'], { size: 16, color: C.violet });
  d.arrow([[890, 258], [890, 318]], { color: C.violet });
  d.arrow([[1100, 258], [1100, 318]], { color: C.violet });
  d.text(995, 300, 'either', { size: 17, anchor: 'middle', color: C.violet });

  d.box(780, 320, 210, 95, { fill: C.spire, title: 'SPIRE agent', lines: ['DaemonSet / CSI'] });
  d.box(780, 470, 210, 95, { fill: C.spire, title: 'SPIRE server', lines: ['issues SVIDs'] });
  d.arrow([[885, 418], [885, 466]], { label: 'node attestation', lx: 893, ly: 448, anchor: 'start', size: 14 });

  d.box(1010, 320, 210, 95, { fill: C.peer, title: 'any other agent', lines: ['same Workload API'] });
  d.box(1010, 470, 210, 95, { fill: C.peer, title: 'its server', lines: ['issues SVIDs'] });
  d.arrow([[1115, 418], [1115, 466]], { label: 'attestation', lx: 1123, ly: 448, anchor: 'start', size: 14 });

  d.box(130, 990, 440, 90, { fill: C.peer, title: 'another workload', lines: ['identity from any SPIFFE agent — same code'] });
  d.arrow([[230, 884], [230, 986]], { color: C.blue, both: true, label: 'mTLS · X.509-SVID', lx: 240, ly: 940, anchor: 'start' });
  d.arrow([[470, 884], [470, 986]], { color: C.blue, label: 'Bearer JWT-SVID', lx: 480, ly: 940, anchor: 'start' });

  d.note(860, 680, 280, 140, ['rotation, bundles, trust', 'domains: handled.', 'you set server.ssl.bundle', 'and maybe allowed-ids.'], 3);
  d.logo(598, 100, 46, L.spring);
  d.logo(890, 78, 40, L.spiffe);
  d.logo(794, 186, 34, L.spiffe);
  for (const y of [327, 477]) d.logo(787, y, 34, L.spire);
  fs.writeFileSync(new URL('../docs/asciidoc/img/how-it-works.svg', import.meta.url), d.svg());
}

// ---------------------------------------------------------------- 2 · the modules
{
  const d = canvas(1500, 1040, 500);
  d.text(750, 52, "What's inside — the modules", { size: 40, cls: 'h', anchor: 'middle' });

  d.box(560, 85, 380, 70, { fill: C.code, title: 'your Spring Boot app' });
  d.arrow([[750, 158], [750, 198]], { label: 'one dependency', lx: 760, ly: 184, anchor: 'start' });
  d.box(560, 200, 380, 80, { fill: C.starter, title: 'spiffe-spring-boot-starter', lines: ['no code: spring-boot-starter + autoconfigure'], color: C.green });

  d.frame(40, 320, 1420, 260, 'spiffe-spring-boot-autoconfigure', C.green, '#f4fcf5');
  const ac = [
    ['SpiffeWorkloadApiAutoConfiguration', 'finds the socket → SpiffeIdentitySource'],
    ['SpiffeSslAutoConfiguration', 'rotating "spiffe" SslBundle · Tomcat SSL context'],
    ['SpiffeWebAutoConfiguration', 'peer filter · @SpiffePeer (MVC + WebFlux)'],
    ['SpiffeSecurityAutoConfiguration', 'X.509 principal · hasSpiffeId()'],
    ['SpiffeResourceServer + JwtClient', 'JwtDecoder · RestClient/WebClient filters'],
    ['SpiffeActuatorAutoConfiguration', 'health "spiffe" · info "spiffe"'],
  ];
  ac.forEach(([t, l], i) => d.box(65 + (i % 3) * 460, 375 + Math.floor(i / 3) * 95, 450, 74, { fill: '#ffffff', title: t, lines: [l], size: 15, titleSize: 17 }));
  d.arrow([[700, 283], [700, 322]], { color: C.green });

  d.frame(40, 630, 1420, 250, 'spiffe-spring-boot-core   (plain Java, no Spring)', C.blue, '#f3f9ff');
  const core = [
    ['SpiffeIdentitySource', 'the one API everything uses', C.core],
    ['WorkloadApiIdentitySource', 'gRPC over unix socket or TCP · reconnects', C.core],
    ['TLS', 'SpiffeKeyManager · SpiffeTrustManager · SpiffeIdMatcher', C.core],
    ['JWT', 'JwtSvidCache · SpiffeJwtValidator', C.core],
    ['workload.proto', 'straight from the SPIFFE spec', C.dep],
  ];
  core.forEach(([t, l, f], i) => d.box(60 + i * 280, 695, 260, 150, { fill: f, title: t, lines: l.split(' · '), size: 15, titleSize: 18 }));
  d.arrow([[505, 583], [505, 627]], { color: C.blue });
  d.arrow([[1235, 583], [1235, 627]], { color: C.blue });

  // core depends on java-spiffe and gRPC only; Spring Boot is the auto-configuration's dependency.
  const deps = [
    ['java-spiffe-core', 'SPIFFE ID, SVID and bundle model'],
    ['grpc-netty-shaded + protobuf', 'versions managed by Spring Boot'],
    ['Spring Boot 4.2 · Java 25', 'web, security, actuator: optional'],
  ];
  deps.forEach((l, i) => d.box(150 + i * 420, 922, 380, 76, { fill: C.dep, lines: l, size: 16 }));
  for (const x of [340, 760]) d.arrow([[x, 883], [x, 918]], { color: '#868e96' });
  d.arrow([[1460, 450], [1484, 450], [1484, 960], [1374, 960]], { color: C.green });

  d.note(1100, 85, 330, 150, ['every integration is optional:', 'it switches on only when its', 'Spring module is on your', 'classpath.'], 2);
  d.logo(574, 97, 46, L.spring);
  d.logo(570, 207, 38, L.spring);
  d.logo(1408, 330, 40, L.spring);
  d.logo(1408, 642, 40, L.spiffe);
  d.logo(1190, 705, 30, L.spiffe);
  d.logo(560, 809, 30, L.spire);
  d.logo(160, 944, 36, L.spiffe);
  d.logo(1002, 942, 40, L.spring);
  fs.writeFileSync(new URL('../docs/asciidoc/img/modules.svg', import.meta.url), d.svg());
}
