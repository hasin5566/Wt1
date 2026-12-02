import http from 'node:http';

export type LabAppId = 'lab_webapp' | 'lab_api';
export type LabPostureProfile = 'vulnerable' | 'partial' | 'hardened';

export interface LabTargetDescriptor {
  id: LabAppId;
  name: string;
  description: string;
  running: boolean;
  port: number | null;
  url: string | null;
  profile: LabPostureProfile;
  sampleRoutes: string[];
  intentionalWeaknesses: string[];
}

interface RunningLabInstance {
  id: LabAppId;
  name: string;
  description: string;
  server: http.Server;
  port: number;
  profile: LabPostureProfile;
}

const LAB_CATALOG: Record<
  LabAppId,
  {
    name: string;
    description: string;
    sampleRoutes: string[];
    weaknessesByProfile: Record<LabPostureProfile, string[]>;
  }
> = {
  lab_webapp: {
    name: 'ShopPulse Educational Storefront (OWASP Top 10 Misconfig Lab)',
    description:
      'Localhost educational storefront demonstrating missing security headers, cookie flag gaps, TRACE, permissive CORS, VCS/API exposure, error verbosity, and reflection hygiene.',
    sampleRoutes: [
      '/',
      '/search?q=example',
      '/login',
      '/openapi.json',
      '/.git/HEAD',
      '/api/debug/config',
      '/api/orders/wh_non_numeric',
    ],
    weaknessesByProfile: {
      vulnerable: [
        'Missing CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, COOP',
        'Session cookie missing HttpOnly, Secure, and SameSite flags',
        'CORS echoes arbitrary Origin + Access-Control-Allow-Credentials: true',
        'HTTP TRACE method enabled (XST surface)',
        'Publicly exposes /.git/HEAD, /openapi.json, and unauthenticated /api/debug/config',
        'Verbose internal stack trace on malformed ?id= query and raw query reflection on /search',
      ],
      partial: [
        'CSP and X-Content-Type-Options: nosniff applied; insecure form & TRACE fixed',
        'Remaining weaknesses: missing HSTS/Referrer-Policy, unauthenticated /api/debug/config still exposed',
      ],
      hardened: ['All lab web headers, cookie flags, CORS, debug endpoints, and error handlers hardened'],
    },
  },
  lab_api: {
    name: 'AuthVault API Gateway (API & Access-Control Lab)',
    description:
      'Localhost REST API lab demonstrating unauthenticated user-export endpoints, Origin: null CORS reflection, missing Cache-Control on auth endpoints, and verbose JSON stack errors.',
    sampleRoutes: ['/', '/login', '/api/v1/users/export', '/openapi.json', '/api/orders/wh_non_numeric'],
    weaknessesByProfile: {
      vulnerable: [
        'CORS trusts Origin: null with Access-Control-Allow-Credentials: true',
        'Unauthenticated /api/v1/users/export returns synthetic user records (broken access control)',
        'Exposed /openapi.json specification and verbose uncaught JSON stack trace on invalid ID',
        'Missing security headers and Cache-Control: no-store on /login',
      ],
      partial: [
        'CORS null-origin trust fixed and stack trace masked',
        'Remaining weakness: /api/v1/users/export still lacks authentication check',
      ],
      hardened: ['API gateway CORS, auth boundary, headers, OpenAPI restriction, and error handling hardened'],
    },
  },
};

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export class LocalSecurityLab {
  private readonly instances = new Map<LabAppId, RunningLabInstance>();
  private readonly profiles = new Map<LabAppId, LabPostureProfile>([
    ['lab_webapp', 'vulnerable'],
    ['lab_api', 'vulnerable'],
  ]);

  public listDescriptors(): LabTargetDescriptor[] {
    return (['lab_webapp', 'lab_api'] as LabAppId[]).map((id) => {
      const meta = LAB_CATALOG[id];
      const running = this.instances.get(id);
      const profile = running ? running.profile : this.profiles.get(id) || 'vulnerable';
      return {
        id,
        name: meta.name,
        description: meta.description,
        running: Boolean(running),
        port: running ? running.port : null,
        url: running ? `http://127.0.0.1:${running.port}/` : null,
        profile,
        sampleRoutes: meta.sampleRoutes,
        intentionalWeaknesses: meta.weaknessesByProfile[profile],
      };
    });
  }

  public getDescriptor(id: LabAppId): LabTargetDescriptor {
    const found = this.listDescriptors().find((d) => d.id === id);
    if (!found) {
      throw new Error(`Unknown lab target: ${id}`);
    }
    return found;
  }

  public getRunningInstance(id: LabAppId): RunningLabInstance | null {
    return this.instances.get(id) || null;
  }

  public async startTarget(id: LabAppId, profile?: LabPostureProfile): Promise<LabTargetDescriptor> {
    if (profile) {
      this.profiles.set(id, profile);
    }
    const existing = this.instances.get(id);
    if (existing) {
      if (profile) {
        existing.profile = profile;
      }
      return this.listDescriptors().find((d) => d.id === id)!;
    }

    const activeProfile = this.profiles.get(id) || 'vulnerable';
    const meta = LAB_CATALOG[id];
    const srv = http.createServer((req, res) => {
      const currentInst = this.instances.get(id);
      const mode: LabPostureProfile = currentInst?.profile || activeProfile;
      if (id === 'lab_webapp') {
        this.handleWebAppRequest(req, res, mode);
      } else {
        this.handleApiGatewayRequest(req, res, mode);
      }
    });

    await new Promise<void>((resolve, reject) => {
      srv.once('error', reject);
      srv.listen(0, '127.0.0.1', () => resolve());
    });

    const addr = srv.address();
    if (!addr || typeof addr === 'string') {
      srv.close();
      throw new Error('Failed to bind local lab loopback port.');
    }

    this.instances.set(id, {
      id,
      name: meta.name,
      description: meta.description,
      server: srv,
      port: addr.port,
      profile: activeProfile,
    });

    return this.listDescriptors().find((d) => d.id === id)!;
  }

  public setTargetProfile(id: LabAppId, profile: LabPostureProfile): LabTargetDescriptor {
    this.profiles.set(id, profile);
    const inst = this.instances.get(id);
    if (inst) {
      inst.profile = profile;
    }
    return this.listDescriptors().find((d) => d.id === id)!;
  }

  public async stopTarget(id: LabAppId): Promise<LabTargetDescriptor> {
    const inst = this.instances.get(id);
    if (inst) {
      this.instances.delete(id);
      await new Promise<void>((resolve) => inst.server.close(() => resolve()));
    }
    return this.listDescriptors().find((d) => d.id === id)!;
  }

  public async stopAll(): Promise<void> {
    const ids = Array.from(this.instances.keys());
    for (const id of ids) {
      await this.stopTarget(id);
    }
  }

  private applyHardenedHeaders(res: http.ServerResponse, profile: LabPostureProfile): void {
    if (profile === 'partial' || profile === 'hardened') {
      res.setHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; frame-ancestors 'none'");
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Frame-Options', 'DENY');
    }
    if (profile === 'hardened') {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
      res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
      res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
      res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
      res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    } else {
      res.setHeader('X-Powered-By', 'Express-Lab-Fixture/1.0');
    }
  }

  private handleWebAppRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    profile: LabPostureProfile,
  ): void {
    const parsed = new URL(req.url || '/', 'http://127.0.0.1');
    const method = (req.method || 'GET').toUpperCase();
    const origin = req.headers.origin;

    this.applyHardenedHeaders(res, profile);

    if (profile === 'vulnerable' && origin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }

    if (method === 'OPTIONS') {
      res.writeHead(204, {
        Allow: profile === 'hardened' ? 'GET, HEAD, OPTIONS' : 'GET, HEAD, OPTIONS, TRACE',
      });
      res.end();
      return;
    }

    if (method === 'TRACE') {
      if (profile === 'vulnerable') {
        const probeHdr = req.headers['x-whitehat-trace-probe'] || '';
        res.writeHead(200, { 'Content-Type': 'message/http' });
        res.end(`TRACE ${parsed.pathname} HTTP/1.1\r\nX-WhiteHat-Trace-Probe: ${String(probeHdr)}\r\n`);
      } else {
        res.writeHead(405, { 'Content-Type': 'text/plain' });
        res.end('Method Not Allowed');
      }
      return;
    }

    if (parsed.pathname === '/.git/HEAD') {
      if (profile === 'vulnerable') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('ref: refs/heads/main\n');
      } else {
        res.writeHead(403, { 'Content-Type': 'text/plain' });
        res.end('Forbidden');
      }
      return;
    }

    if (parsed.pathname === '/openapi.json') {
      if (profile !== 'hardened') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            openapi: '3.0.3',
            info: { title: 'ShopPulse Educational Lab API', version: '1.0.0' },
            paths: {
              '/api/debug/config': { get: { summary: 'Synthetic lab diagnostics' } },
              '/api/orders/{id}': { get: { summary: 'Synthetic order status' } },
            },
          }),
        );
      } else {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Authentication required' }));
      }
      return;
    }

    if (parsed.pathname === '/api/debug/config') {
      if (profile !== 'hardened') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            debugMode: true,
            environment: 'educational-local-lab',
            internalGateway: 'http://lab-fixture.invalid',
            sampleFeatureFlag: 'synthetic-non-secret-value',
          }),
        );
      } else {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Debug endpoint disabled in hardened profile' }));
      }
      return;
    }

    if (parsed.pathname === '/api/orders/wh_non_numeric') {
      if (profile === 'vulnerable') {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'TypeError: Cannot parse non-numeric order ID',
            stack: 'at Object.<anonymous> (/opt/lab/shop-pulse/routes/orders.ts:42:11)',
          }),
        );
      } else {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid order identifier format.' }));
      }
      return;
    }

    if (parsed.pathname === '/login') {
      if (profile === 'hardened') {
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('RateLimit-Limit', '10');
        res.setHeader('Set-Cookie', 'lab_session=fixture; HttpOnly; Secure; SameSite=Strict; Path=/');
      } else {
        res.setHeader('Set-Cookie', 'lab_session=fixture; Path=/');
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><head><title>ShopPulse Login</title></head><body>
        <h1>ShopPulse Educational Lab Login</h1>
        <form method="POST" action="${profile === 'vulnerable' ? 'http://127.0.0.1/login' : '/login'}">
          ${profile === 'hardened' ? '<input type="hidden" name="csrf_token" value="lab-csrf-token" />' : ''}
          <input name="email" type="email" />
          <button type="submit">Sign In</button>
        </form>
      </body></html>`);
      return;
    }

    if (parsed.pathname === '/search') {
      const qRaw = parsed.searchParams.get('q') || '';
      const safeEcho =
        profile === 'hardened'
          ? 'Catalog filter applied via allowlisted query tokens (reflection disabled).'
          : profile === 'vulnerable'
            ? qRaw
            : escapeHtml(qRaw);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><head><title>ShopPulse Search</title></head><body>
        <p>Search query: ${safeEcho}</p>
        <a href="/login">Sign in</a>
      </body></html>`);
      return;
    }

    if (parsed.pathname === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('User-agent: *\nDisallow: /api/debug/config\n');
      return;
    }

    if (parsed.pathname === '/.well-known/security.txt') {
      if (profile === 'hardened') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('Contact: mailto:lab-security@example.invalid\n');
      } else {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not found');
      }
      return;
    }

    if (profile === 'hardened') {
      res.setHeader('Set-Cookie', 'lab_session=fixture; HttpOnly; Secure; SameSite=Strict; Path=/');
    } else {
      res.setHeader('Set-Cookie', 'lab_session=fixture; Path=/');
    }

    const qRoot = parsed.searchParams.get('q') || '';
    const qDisplay = profile === 'hardened' ? '' : profile === 'vulnerable' ? qRoot : escapeHtml(qRoot);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><html><head><title>ShopPulse Educational Storefront</title></head><body>
      <h1>ShopPulse Educational Lab (${profile})</h1>
      ${qDisplay ? `<p>Filter: ${qDisplay}</p>` : ''}
      <nav>
        <a href="/search?q=catalog">Catalog Search</a>
        <a href="/login">Customer Login</a>
        <a href="/api/debug/config">Debug Config</a>
        <a href="https://partner.example.invalid" target="_blank" ${profile === 'hardened' ? 'rel="noopener noreferrer"' : ''}>Partner Docs</a>
      </nav>
      <form method="POST" action="${profile === 'vulnerable' ? 'http://127.0.0.1/checkout' : '/checkout'}">
        ${profile === 'hardened' ? '<input type="hidden" name="csrf_token" value="lab-csrf-token" />' : ''}
        <input type="text" name="item" />
      </form>
    </body></html>`);
  }

  private handleApiGatewayRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    profile: LabPostureProfile,
  ): void {
    const parsed = new URL(req.url || '/', 'http://127.0.0.1');
    const origin = req.headers.origin;
    this.applyHardenedHeaders(res, profile);

    if (profile === 'vulnerable' && origin === 'null') {
      res.setHeader('Access-Control-Allow-Origin', 'null');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }

    if (parsed.pathname === '/api/v1/users/export') {
      if (profile !== 'hardened') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            exportCount: 2,
            users: [
              { id: 1, handle: 'synthetic-demo-1', role: 'viewer' },
              { id: 2, handle: 'synthetic-demo-2', role: 'editor' },
            ],
          }),
        );
      } else {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Bearer authorization required for user exports' }));
      }
      return;
    }

    if (parsed.pathname === '/openapi.json') {
      if (profile === 'vulnerable') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            openapi: '3.0.3',
            info: { title: 'AuthVault Gateway Lab', version: '1.0.0' },
            paths: { '/api/v1/users/export': { get: { summary: 'Synthetic export' } } },
          }),
        );
      } else {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'API schema restricted' }));
      }
      return;
    }

    if (parsed.pathname === '/api/orders/wh_non_numeric') {
      if (profile === 'vulnerable') {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'SQLITE_ERROR: malformed synthetic identifier',
            stack: 'at Object.<anonymous> (/opt/lab/auth-vault/handler.ts:19:5)',
          }),
        );
      } else {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Malformed identifier' }));
      }
      return;
    }

    if (parsed.pathname === '/login') {
      if (profile === 'hardened') {
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('RateLimit-Limit', '10');
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ endpoint: '/login', status: 'ready', profile }));
      return;
    }

    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><html><head><title>AuthVault API Gateway Lab</title></head><body>
      <h1>AuthVault Educational API Lab (${profile})</h1>
      <a href="/api/v1/users/export">Users Export</a>
      <a href="/login">Gateway Login</a>
    </body></html>`);
  }
}
