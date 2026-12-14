import Link from 'next/link';
import { Tabs, Tab } from 'fumadocs-ui/components/tabs';
import { DynamicCodeBlock } from 'fumadocs-ui/components/dynamic-codeblock';
import type { Metadata } from 'next';
import {
  Building2,
  Code,
  Database,
  FileJson,
  KeyRound,
  LayoutDashboard,
  Lock,
  Puzzle,
  RefreshCw,
  ScrollText,
  ShieldCheck,
  Smartphone,
} from 'lucide-react';
import { appName, siteDescription } from '@/lib/shared';

const homeTitle = `${appName} — Self-hosted authentication for Go`;

export const metadata: Metadata = {
  // .absolute bypasses the root layout's "%s | go-auth" template — the
  // home page's title already includes the brand name, so templating it
  // would double up into "... for Go | go-auth".
  title: { absolute: homeTitle },
  description: siteDescription,
  alternates: {
    canonical: '/',
  },
  openGraph: {
    title: homeTitle,
    url: '/',
    images: '/background.webp',
  },
  twitter: {
    title: homeTitle,
    images: '/background.webp',
  },
};

const features = [
  {
    icon: KeyRound,
    title: 'Sign-in, your way',
    description: 'Email and password, Google and GitHub sign-in, public or invite-only signup, email verification and password recovery.',
  },
  {
    icon: RefreshCw,
    title: 'Sessions that rotate',
    description: 'HttpOnly cookie sessions with refresh-token rotation, idle expiry and a lifetime limit. Your app and its admin panel sign in separately.',
  },
  {
    icon: Smartphone,
    title: 'Two-factor authentication',
    description: 'Optional email codes for every account, and required for admin accounts unless you turn it off.',
  },
  {
    icon: Building2,
    title: 'Organizations',
    description: 'Multi-tenant organizations with roles, invitations and an active organization for each session.',
  },
  {
    icon: ShieldCheck,
    title: 'Roles and permissions',
    description: 'Opt-in roles for your app and for each organization, with custom roles and your own business permissions.',
  },
  {
    icon: LayoutDashboard,
    title: 'Admin API',
    description: 'Manage users, sessions, organizations, invitations and audit logs over HTTP, behind the admin UI you build.',
  },
  {
    icon: Lock,
    title: 'Secure by default',
    description: 'Origin checks, signed CSRF tokens, per-route rate limits, and credential flows that resist email enumeration.',
  },
  {
    icon: ScrollText,
    title: 'Audit logs',
    description: 'Opt-in durable audit records with a transactional outbox, delivered to your sinks with retries and a dead-letter queue.',
  },
  {
    icon: Database,
    title: 'Your database',
    description: 'PostgreSQL, MySQL or SQLite, with versioned migrations built in. Add Redis to share caches and rate limits across replicas.',
  },
  {
    icon: Code,
    title: 'TypeScript SDK',
    description: 'Typed clients for Next.js, React, server-rendered apps and plain TypeScript, with cookies, CSRF and errors handled for you.',
  },
  {
    icon: FileJson,
    title: 'OpenAPI 3.1',
    description: 'A reference document of every route your configuration mounts, ready for API explorers and generated clients.',
  },
  {
    icon: Puzzle,
    title: 'Every part replaceable',
    description: 'Swap the mailer, email templates, OAuth providers, password hasher, rate-limit store and audit sinks.',
  },
];

const packageManagers = [
  { name: 'npm', add: 'npm install' },
  { name: 'pnpm', add: 'pnpm add' },
  { name: 'yarn', add: 'yarn add' },
  { name: 'bun', add: 'bun add' },
];

// The install command for each package manager, each with a copy button.
function InstallCommand({ packages }: { packages: string }) {
  return (
    <Tabs items={packageManagers.map((manager) => manager.name)}>
      {packageManagers.map((manager) => (
        <Tab key={manager.name} value={manager.name}>
          <DynamicCodeBlock lang="bash" code={`${manager.add} ${packages}`} />
        </Tab>
      ))}
    </Tabs>
  );
}

export default function HomePage() {
  return (
    <>
      {/* Background image  */}
      <div className="fixed inset-0 z-0 pointer-events-none  bg-cover bg-center bg-no-repeat" style={{ backgroundImage: "url('/background.webp')" }} />
      {/* Light overlay */}
      <div className="fixed inset-0 z-0 pointer-events-none bg-linear-to-b from-white/50 via-white/70 to-white/95 dark:from-black/40 dark:via-black/70 dark:to-black/95" />


      <main className="relative z-10 flex-1">
        {/* Hero */}
        <section className="relative flex flex-col items-center text-center px-6 pt-32 pb-20 sm:pt-44 sm:pb-28">
          <span className="inline-flex items-center rounded-full border border-gray-300 dark:border-white/15 bg-white/50 dark:bg-transparent px-4 py-1.5 text-xs font-medium text-gray-600 dark:text-white/60 mb-6">
            Pre-1.0 — the API may change before release
          </span>

          <h1 className="text-4xl sm:text-6xl lg:text-7xl font-bold tracking-tight max-w-4xl text-balance leading-[1.1] text-gray-900 dark:text-white">
            Self hosted auth for{' '}
            {/* Go's own brand blue, in two shades so it clears WCAG large-text
                contrast on both the light and dark backgrounds. */}
            <span className="text-[#007D9C] dark:text-[#00ADD8]">GO</span>
          </h1>

          <p className="mt-7 text-base sm:text-lg max-w-2xl text-balance leading-relaxed text-gray-700 dark:text-white/50">
            A complete self-hosted authentication library for Go <br /> email/password, OAuth, organizations, with CSRF protection and rate limiting.<br />
            Configure it with plain Go, mount the
            routes, and you have a real auth system in an afternoon.
          </p>

          <div className="mt-12 flex flex-col sm:flex-row gap-4">
            <Link
              href="/docs"
              className="inline-flex items-center justify-center rounded-full bg-gray-900 dark:bg-white text-white dark:text-black px-9 py-2.5 text-[15px] font-medium transition-all hover:opacity-90"
            >
              Get Started
            </Link>
            <a
              href="https://github.com/nazimdjebloun/go-auth"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center justify-center rounded-full border border-gray-300 dark:border-white/15 bg-white/50 dark:bg-transparent text-gray-700 dark:text-white/70 px-9 py-2.5 text-[15px] font-medium transition-all hover:border-gray-400 dark:hover:border-white/30"
            >
              <svg className="mr-2 h-4 w-4" viewBox="0 0 24 24" fill="currentColor">
                <path d="M12 0c-6.626 0-12 5.373-12 12 0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.304 3.492.997.107-.775.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.467-5.931 0-1.311.469-2.381 1.236-3.221-.124-.303-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23.957-.266 1.983-.399 3.003-.404 1.02.005 2.047.138 3.006.404 2.291-1.552 3.297-1.23 3.297-1.23.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576 4.765-1.589 8.199-6.086 8.199-11.386 0-6.627-5.373-12-12-12z" />
              </svg>
              GitHub
            </a>
          </div>
        </section>

        {/* Code Snippets */}
        <section className="max-w-4xl mx-auto px-6 pb-24 sm:pb-32">
          <h2 className="text-center text-2xl sm:text-3xl font-bold tracking-tight text-gray-900 dark:text-white">
            Configured in plain Go
          </h2>
          <p className="mt-3 mb-6 text-center text-sm text-gray-700 dark:text-white/60">
            One typed option per feature, checked when your app starts.
            {' '}<Link href="/docs/guides/onboarding" className="underline underline-offset-4">Build your first app</Link> in a few minutes.
          </p>
          <div className="mb-6 flex flex-col gap-4">
            <DynamicCodeBlock
              lang="bash"
              code="go get github.com/nazimdjebloun/go-auth"
              codeblock={{ title: 'The library' }}
            />
            <DynamicCodeBlock
              lang="bash"
              code="go get -tool github.com/nazimdjebloun/go-auth/cmd/goauth"
              codeblock={{ title: 'The goauth CLI, for migrations' }}
            />
          </div>
          <Tabs items={['App', 'Authentication', 'Provider', 'Session', 'Browser', 'Database', 'Security', 'Organizations']}>
            <Tab>
              <DynamicCodeBlock lang="go" code={`// Required app, secret, origin, and production mailer configuration.
cfg, err := goauth.NewConfig(
    goauth.WithApp(goauth.AppConfig{
        Name:    "MyApp",
        BaseURL: "https://myapp.com",
        Database: goauth.DatabaseConfig{
            URL:    os.Getenv("DATABASE_URL"),
            Driver: goauth.DriverPostgres,
        },
        Environment: goauth.EnvironmentProd,
    }),

    // Keep a persistent secret of at least 32 random bytes.
    // CSRF, OAuth, and email-code keys are derived from it.
    // To rotate it, set Previous to the old secret while sign-ins drain.
    goauth.WithSecret(goauth.Secret{Current: os.Getenv("AUTH_SECRET")}),

    // BaseURL's origin is allowed automatically; AllowedOrigins
    // lists only additional frontends.
    goauth.WithBrowser(goauth.BrowserConfig{
        APIURL: "https://api.myapp.com",
    }),

    goauth.WithMailer(myMailer), // your configured port.Mailer
)
if err != nil {
    log.Fatal(err)
}

auth, err := goauth.New(context.Background(), cfg)
if err != nil {
    log.Fatal(err)
}
// After your HTTP server shuts down, call auth.Shutdown(ctx),
// or auth.Close() for a five-second deadline.
// Signup stays closed until WithRegistration explicitly opens it.`} />
            </Tab>
            <Tab>
              <DynamicCodeBlock lang="go" code={`// Login methods and new-account methods are independent.
goauth.WithAuthentication(goauth.AuthenticationConfig{
    EmailPassword: true,
    OAuth:         false,
}),

// This example explicitly opens public password signup.
// Keep AllowPublic false for a closed installation.
goauth.WithRegistration(goauth.RegistrationConfig{
    AllowPublic:              true,
    EmailPassword:            true,
    OAuth:                    false,
    InviteSignup:             false,
    RequireEmailVerification: true,
}),

goauth.WithTwoFactor(goauth.TwoFactorConfig{
    RequireEmail2FA: true,
}),

// Configure a mailer for verification and 2FA.
// InviteSignup controls new-account invites; organization invites
// are independent. Verification also restricts existing unverified sessions.`} />
            </Tab>
            <Tab>
              <DynamicCodeBlock lang="go" code={`cfg, err := goauth.NewConfig(
    // ... WithApp, WithSecret, WithBrowser and a mailer are required too

    goauth.WithAuthentication(goauth.AuthenticationConfig{
        EmailPassword: true,
        OAuth:         true,
    }),
    goauth.WithRegistration(goauth.RegistrationConfig{
        AllowPublic:              true,
        EmailPassword:            true,
        OAuth:                    true,
        RequireEmailVerification: true,
    }),

    // Plug in OAuth providers — interface is fully pluggable
    goauth.WithProvider(google.New(google.Config{
        ClientID:     os.Getenv("GOOGLE_CLIENT_ID"),
        ClientSecret: os.Getenv("GOOGLE_CLIENT_SECRET"),
        RedirectURL:  os.Getenv("GOOGLE_REDIRECT_URL"),
    })),
    goauth.WithProvider(github.New(github.Config{
        ClientID:     os.Getenv("GITHUB_CLIENT_ID"),
        ClientSecret: os.Getenv("GITHUB_CLIENT_SECRET"),
        RedirectURL:  os.Getenv("GITHUB_REDIRECT_URL"),
    })),
)
if err != nil {
    log.Fatal(err)
}`} />
            </Tab>
            <Tab>
              <DynamicCodeBlock lang="go" code={`goauth.WithSession(goauth.SessionConfig{
    TTL:             30 * 24 * time.Hour,
    IdleTTL:         7 * 24 * time.Hour,
    RefreshTokenTTL: 30 * 24 * time.Hour,
    MaxLifetime:     0, // 0 = no absolute cap

    // Both are *time.Duration, so "left unset" and "explicitly off" can't
    // collide: nil uses the default (5s / 5m), goauth.Duration(0) turns
    // the feature off.
    GraceWindow:   goauth.Duration(5 * time.Second),
    TouchDebounce: goauth.Duration(5 * time.Minute),
}),`} />
            </Tab>
            <Tab>
              <DynamicCodeBlock lang="go" code={`goauth.WithBrowser(goauth.BrowserConfig{
    APIURL: "https://api.myapp.com",
    // AppConfig.BaseURL (https://myapp.com) is already allowed;
    // list only the other frontends.
    AllowedOrigins: []string{"https://admin.myapp.com"},
    Cookies: goauth.CookieConfig{
        Name:               "goauth_session",
        RefreshName:        "goauth_refresh",
        ChallengeName:      "_2fa_challenge",
        CSRFName:           "_csrf",
        AdminName:          "goauth_admin_session",
        AdminRefreshName:   "goauth_admin_refresh",
        AdminChallengeName: "_goauth_admin_2fa_challenge",
        AdminCSRFName:      "_goauth_admin_csrf",
        Domain:             "", // host-only
        SameSite:           http.SameSiteLaxMode,
    },
}),

// The admin client sends X-GoAuth-Session: admin on every request;
// the app omits it. Both call one API directly with independent logins.
// Cookie fields can retain their defaults, and every cookie uses Path /.
//
// Cookies are Secure, except with an http:// APIURL in EnvironmentDev.
// Lax and Strict cookies need the frontend and API on one site;
// NewConfig rejects a cross-site origin unless SameSite is None,
// and SameSite=None always requires Secure, including in development.`} />
            </Tab>
            <Tab>
              <DynamicCodeBlock lang="go" code={`// Option 1: Connection string (library manages the pool)
goauth.WithApp(goauth.AppConfig{
    Name:    "MyApp",
    BaseURL: "http://localhost:3000",
    Environment: goauth.EnvironmentDev,
    Database: goauth.DatabaseConfig{
        URL:    "postgres://user:pass@localhost:5432/goauth?sslmode=disable",
        Driver: goauth.DriverPostgres,
    },
}),

// Option 2: Pre-opened *sql.DB
// goauth.WithApp(goauth.AppConfig{
//     Database: goauth.DatabaseConfig{DB: sqlDB},
// })

// Option 3: Pre-opened pgx pool
// goauth.WithApp(goauth.AppConfig{
//     Database: goauth.DatabaseConfig{Pool: pgxPool},
// })

// Other drivers:
// goauth.WithApp(goauth.AppConfig{
//     Database: goauth.DatabaseConfig{Driver: goauth.DriverSQLite},
// })

// Optional Redis cache: pass your own go-redis v9 client
// (standalone, Sentinel, or Cluster). You own opening and
// closing it. SQL stays the authority — snapshot misses and
// failures fall back to SQL, and rate limits fail closed with
// 503 rate_limit_unavailable when Redis is unreachable.
// goauth.WithRedis(goauth.RedisConfig{
//     Client: redisClient,
//     // Sessions, Tokens, RateLimits, TwoFactorNotifications:
//     // nil enables a capability; a *false pointer opts out.
// })
`} />
            </Tab>
            <Tab>
              <DynamicCodeBlock lang="go" code={`goauth.WithSecurity(goauth.SecurityConfig{
    PasswordPolicy: domain.PasswordPolicy{
        MinLength:        8,
        MaxLength:        128,
        RequireLetter:    true,
        RequireUppercase: false,
        RequireDigit:     true,
        RequireSpecial:   false,
    },

    // Optional self-service email replacement (default off; needs a
    // mailer and migration revision 4). Each WithSecurity call replaces
    // the whole group, so include every field in one call.
    AllowEmailChange: true,

    // Email links are BaseURL plus a path. Outside EnvironmentDev an
    // http:// BaseURL is rejected unless InsecureEmailLinks is set.
}),

// Lengths count Unicode code points. Explicit rule flags are literal.
// The selected algorithm separately limits the actual hashing input.
// PasswordPolicy{MinLength: 12} is a length-only policy.
//
// Browser origins and cookies belong in WithBrowser. Signed double-submit
// CSRF and origin validation are mandatory. Bootstrap /auth/csrf-token
// JSON with credentials, echo X-CSRF-Token on writes, and consume token
// replacements from response headers. All auth/CSRF cookies are HttpOnly.
//
// Fixed-window rate limiter, keyed on the matched route pattern plus
// the client IP, on by default. Routes merge over the built-in per-route
// limits, and zero fields keep their defaults. The in-memory store is
// built for you and is bounded — set Store for a shared one across
// instances. WithProxy sets which proxies may supply the client IP.
goauth.WithRateLimit(goauth.RateLimitConfig{
    Default: ratelimit.Rate{Requests: 60, Window: time.Minute},
    Routes: map[string]ratelimit.Rate{
        routes.Login: {Requests: 5, Window: time.Minute},
    },
}),

// Password hashing groups the algorithm, pepper and work limits in one
// call. Omit it for bcrypt cost 12 with a private four-operation limit;
// Concurrency lowers that, or share one WorkLimiter across Auth
// instances. Busy password work returns 503 password_work_busy, distinct
// from wrong-password errors. Password policy stays in WithSecurity.`} />
            </Tab>
            <Tab>
              <DynamicCodeBlock lang="go" code={`goauth.WithOrganizations(goauth.OrganizationConfig{
    Enabled:        true,
    MaxOrgsPerUser: 10,
    InviteTTL:      7 * 24 * time.Hour,
}),

// Organization invites are independent of WithRegistration.InviteSignup
// and can be used while public account registration is closed.
goauth.WithMailer(myMailer),`} />
            </Tab>
          </Tabs>
        </section>

        {/* TypeScript SDK */}
        <section className="max-w-4xl mx-auto px-6 pb-24 sm:pb-32">
          <h2 className="text-center text-2xl sm:text-3xl font-bold tracking-tight text-gray-900 dark:text-white">
            A TypeScript SDK for your frontend
          </h2>
          <p className="mt-3 mb-6 text-center text-sm text-gray-700 dark:text-white/60">
            Typed methods for every go-auth route, with cookies, CSRF tokens and errors handled for you.
            {' '}Packages for <Link href="/docs/sdk/nextjs" className="underline underline-offset-4">Next.js</Link>,
            {' '}<Link href="/docs/sdk/react" className="underline underline-offset-4">React</Link>,
            {' '}<Link href="/docs/sdk/ssr" className="underline underline-offset-4">apps that render on the server</Link>
            {' '}and <Link href="/docs/sdk/client" className="underline underline-offset-4">plain TypeScript</Link>.
          </p>
          <Tabs items={['Next.js', 'React', 'SSR apps', 'Plain TypeScript']}>
            <Tab>
              <InstallCommand packages="@go-auth/nextjs" />
              <DynamicCodeBlock lang="tsx" code={`// lib/go-auth-server.ts
import { createGoAuthServer } from '@go-auth/nextjs/server';
import { goAuthConfig } from '@/go-auth.config';

export const goAuthServer = createGoAuthServer({ baseUrl: '/api', config: goAuthConfig });

// app/dashboard/page.tsx: a server component
import { goAuthServer } from '@/lib/go-auth-server';

export default async function Dashboard() {
  const { user } = await goAuthServer.requireSession();
  return <h1>Welcome back, {user.name}</h1>;
}`} />
            </Tab>
            <Tab>
              <InstallCommand packages="@go-auth/react" />
              <DynamicCodeBlock lang="tsx" code={`// src/lib/go-auth.ts
import { createGoAuthClient } from '@go-auth/react';
import { goAuthConfig } from '@/go-auth.config';

export const goAuth = createGoAuthClient({ baseUrl: '/api', config: goAuthConfig });

// src/app.tsx, rendered inside <GoAuthProvider client={goAuth}>
import { AuthGate } from '@go-auth/react';

export function App() {
  return (
    <AuthGate loading={<p>Loading…</p>} signedOut={<SignIn />}>
      <Dashboard />
    </AuthGate>
  );
}

function Dashboard() {
  const user = goAuth.useUser();

  return (
    <>
      <h1>Welcome back, {user.name}</h1>
      <button onClick={() => goAuth.signOut()}>Sign out</button>
    </>
  );
}`} />
            </Tab>
            <Tab>
              <InstallCommand packages="@go-auth/ssr @go-auth/react" />
              <DynamicCodeBlock lang="ts" code={`// src/lib/go-auth.server.ts
import { goAuthConfig } from '@/go-auth.config';

export const goAuthOptions = {
  baseUrl: process.env.GOAUTH_URL!,
  config: goAuthConfig,
};

// src/dashboard.server.ts: runs on the server with the incoming Request
import { getSession } from '@go-auth/ssr';

export async function loadDashboard(request: Request) {
  const session = await getSession(request, goAuthOptions);

  if (session.status === 'signedOut') {
    throw redirect('/login?next=/dashboard'); // your framework's redirect
  }
  if (session.status !== 'signedIn') {
    return { user: null }; // not sure yet: let the browser finish
  }
  return { user: session.user };
}`} />
            </Tab>
            <Tab>
              <InstallCommand packages="@go-auth/client" />
              <DynamicCodeBlock lang="ts" code={`import { createGoAuthClient, errorMessage } from '@go-auth/client';
import { goAuthConfig } from './go-auth.config';

export const goAuth = createGoAuthClient({ baseUrl: '/api', config: goAuthConfig });

// One auth state, kept in sync across tabs.
goAuth.store.subscribe((state) => {
  if (state.isAuthenticated) console.log(\`Signed in as \${state.user.name}\`);
});
await goAuth.store.init();

try {
  const result = await goAuth.signIn.email({ email, password });
  if (result.step === 'two_factor') {
    await goAuth.pending.verify(code);
  }
} catch (err) {
  // Every go-auth error code, as a sentence your users can read.
  showError(errorMessage(err));
}`} />
            </Tab>
          </Tabs>
        </section>

        {/* Features */}
        <section className="max-w-6xl mx-auto px-6 pb-24 sm:pb-32">
          <h2 className="text-center text-2xl sm:text-3xl font-bold tracking-tight text-gray-900 dark:text-white">
            Everything an auth system needs
          </h2>
          <p className="mt-3 mb-10 text-center text-sm text-gray-700 dark:text-white/60">
            Built into the library, running in your app, stored in your database.
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-6">
            {features.map((f) => (
              <div
                key={f.title}
                className="rounded-2xl p-7 bg-white/60 dark:bg-white/3 border border-gray-200 dark:border-white/6 backdrop-blur-md transition-all duration-300 hover:bg-white/80 dark:hover:bg-white/5"
              >
                <f.icon className="mb-4 size-6 text-gray-500 dark:text-white/60" aria-hidden />
                <h3 className="text-base font-semibold text-[#005A73] dark:text-[#00ADD8]">{f.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-gray-500 dark:text-white/45">{f.description}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Footer */}
        <footer className="px-6 pb-8">
          <div className="max-w-6xl mx-auto border-t border-gray-200 dark:border-white/6 pt-10">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-10 mb-10 text-center sm:text-left">
              <div className="sm:col-span-2">
                <span className="text-xl font-bold tracking-tight text-gray-900 dark:text-white">
                  go-auth
                </span>
                <p className="mt-3 max-w-sm mx-auto sm:mx-0 text-sm leading-relaxed text-gray-700 dark:text-white/50">
                  Self-hosted authentication for <span className="text-[#005A73] dark:text-[#00ADD8]">Go</span>, with a TypeScript SDK for your frontend.
                  Your app, your database, your users.
                </p>
              </div>

              <div>
                <h4 className="text-sm font-semibold text-gray-900 dark:text-white/80 mb-3">Docs</h4>
                <nav className="flex flex-col items-center sm:items-start gap-2.5 text-sm text-gray-700 dark:text-white/50">
                  <Link href="/docs" className="hover:text-gray-900 dark:hover:text-white transition-colors">Introduction</Link>
                  <Link href="/docs/installation" className="hover:text-gray-900 dark:hover:text-white transition-colors">Installation</Link>
                  <Link href="/docs/guides/onboarding" className="hover:text-gray-900 dark:hover:text-white transition-colors">Your first app</Link>
                  <Link href="/docs/configuration" className="hover:text-gray-900 dark:hover:text-white transition-colors">Configuration</Link>
                  <Link href="/docs/security" className="hover:text-gray-900 dark:hover:text-white transition-colors">Security</Link>
                  <Link href="/docs/api-reference" className="hover:text-gray-900 dark:hover:text-white transition-colors">API reference</Link>
                  <Link href="/docs/changelog" className="hover:text-gray-900 dark:hover:text-white transition-colors">Changelog</Link>
                </nav>
              </div>

              <div>
                <h4 className="text-sm font-semibold text-gray-900 dark:text-white/80 mb-3">SDK</h4>
                <nav className="flex flex-col items-center sm:items-start gap-2.5 text-sm text-gray-700 dark:text-white/50">
                  <Link href="/docs/sdk/nextjs" className="hover:text-gray-900 dark:hover:text-white transition-colors">Next.js</Link>
                  <Link href="/docs/sdk/react" className="hover:text-gray-900 dark:hover:text-white transition-colors">React</Link>
                  <Link href="/docs/sdk/ssr" className="hover:text-gray-900 dark:hover:text-white transition-colors">SSR apps</Link>
                  <Link href="/docs/sdk/client" className="hover:text-gray-900 dark:hover:text-white transition-colors">Plain TypeScript</Link>
                </nav>
              </div>

              <div>
                <h4 className="text-sm font-semibold text-gray-900 dark:text-white/80 mb-3">Resources</h4>
                <nav className="flex flex-col items-center sm:items-start gap-2.5 text-sm text-gray-700 dark:text-white/50">
                  <a href="https://github.com/nazimdjebloun/go-auth" target="_blank" rel="noopener noreferrer" className="hover:text-gray-900 dark:hover:text-white transition-colors">GitHub</a>
                  <a href="https://pkg.go.dev/github.com/nazimdjebloun/go-auth" target="_blank" rel="noopener noreferrer" className="hover:text-gray-900 dark:hover:text-white transition-colors">Go package</a>
                  <a href="https://www.npmjs.com/org/go-auth" target="_blank" rel="noopener noreferrer" className="hover:text-gray-900 dark:hover:text-white transition-colors">npm packages</a>
                  <Link href="/blog" className="hover:text-gray-900 dark:hover:text-white transition-colors">Blog</Link>
                  <a href="https://github.com/nazimdjebloun/go-auth/issues" target="_blank" rel="noopener noreferrer" className="hover:text-gray-900 dark:hover:text-white transition-colors">Report an issue</a>
                </nav>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row items-center justify-center sm:justify-between gap-3 border-t border-gray-200 dark:border-white/6 pt-6 text-xs text-gray-600 dark:text-white/30 text-center sm:text-left">
              <span>© 2026 go-auth. Released under the MIT License.</span>
              <a href="https://github.com/nazimdjebloun/go-auth" target="_blank" rel="noopener noreferrer" className="hover:text-gray-900 dark:hover:text-white/60 transition-colors">Source code</a>
            </div>
          </div>
        </footer>
      </main>
    </>
  );
}
