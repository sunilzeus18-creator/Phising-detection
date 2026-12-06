import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  ArrowRight, ChartNoAxesColumn, Download, Eye, EyeOff, History, House, Image as ImageIcon,
  Link2, LogOut, Mail, ShieldCheck,
} from 'lucide-react';
import {
  AdminDomainRefreshPanel,
  DomainIntelligenceCard,
  type DomainIntelligenceResult,
} from './DomainIntelSection';
import './style.css';

const API = import.meta.env.VITE_API_URL
  || (import.meta.env.DEV ? '' : `http://${window.location.hostname}:8000`);
const AUTH_ERROR = 'Invalid email or password. If you just signed up, signup may have been rate-limited; if the email was already registered, use its existing password. After repeated attempts, wait 5 minutes before trying again.';

type User = { id: string; email: string; role: 'user' | 'analyst' | 'admin' };
type Session = { access_token: string; user: User };
type SimilarDomain = {
  brand: string;
  official_domain: string;
  candidate_label?: string;
  similarity_percent: number;
  algorithm: string;
  reasons: string[];
  reference_status?: string;
};
type UrlAnalysis = {
  input_url: string;
  valid: boolean;
  original_domain?: string;
  unicode_normalized_domain?: string;
  ascii_punycode_domain?: string;
  registered_domain?: string | null;
  structure?: Record<string, string | number | boolean>;
  idn?: {
    scripts?: string[];
    mixed_scripts?: boolean;
    confusable_characters?: { character: string; codepoint: string; name: string }[];
    bidi_control_characters?: { character: string; codepoint: string; name: string }[];
    idna_valid?: boolean;
    has_punycode?: boolean;
    confusable_coverage?: string;
  };
  brand_match?: {
    status: string;
    match?: {
      brand?: string;
      official_domain?: string;
      submitted_registered_domain?: string;
      match_type?: string;
      reference_status?: string;
      source?: string;
    } | null;
    similarity?: SimilarDomain | null;
    reasons?: string[];
  };
  similar_domains?: SimilarDomain[];
  domain_intelligence?: DomainIntelligenceResult | null;
  signals?: { label: string; points: number }[];
  active_checks?: Record<string, { status: string; reason?: string; providers?: Record<string, { status: string }> }>;
  risk_policy?: { verdict: string; band: string };
};
type Evidence = { source: string; label: string; points?: number; url?: string; value?: string };
type Result = {
  id: string;
  risk_score: number;
  risk_category?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  verdict: string;
  confidence: number;
  confidence_basis?: string;
  recommended_actions?: string[];
  heuristic_risk_score?: number;
  ml_risk_score?: number;
  ml_attribution?: MlPrediction;
  signals: { label: string; points: number }[];
  links?: string[];
  submitted_url?: string;
  url_analysis?: UrlAnalysis;
  url_analyses?: UrlAnalysis[];
  domain_intelligence?: DomainIntelligenceResult | null;
  cross_modal?: {
    mentioned_brands: { brand: string; brand_key?: string }[];
    relationships: {
      type: string;
      brand: string;
      official_domains: string[];
      submitted_registered_domain: string;
      url?: string;
      explanation: string;
      reference_status: string;
      adds_risk_points: boolean;
    }[];
    note: string;
  };
  evidence?: Evidence[];
  email?: {
    headers?: {
      from?: string;
      reply_to?: string;
      subject?: string;
      spf?: string;
      dkim?: string;
      dmarc?: string;
      reply_to_mismatch?: boolean;
    };
    attachments?: { filename: string; extension: string; bytes: number; risky_extension: boolean }[];
    signals?: { label: string; points: number }[];
    links?: string[];
  };
  visual?: {
    format?: string;
    size?: number[];
    sha256?: string;
    phash?: string;
    qr_payloads?: string[];
    qr_decode_status?: string;
    qr_decoder?: string | null;
    qr_analysis?: {
      type: string;
      status: string;
      payload: string;
      payee_vpa?: string;
      payee_name?: string;
      amount?: string;
      currency?: string;
      note: string;
    }[];
  };
  url_model?: {
    available: boolean;
    predicted_label: string | null;
    class_probabilities: Record<string, number>;
    confidence: number | null;
    model_version: string | null;
    note?: string;
  };
};
type MlMetrics = {
  available?: boolean;
  dataset?: Record<string, unknown> | null;
  accuracy?: number;
  precision?: number;
  recall?: number;
  f1?: number;
  samples?: number;
  confusion_matrix?: number[][];
  confusion_matrix_labels?: string[];
  model_version?: string;
  note?: string;
};
type MlPrediction = {
  available: boolean;
  predicted_label: 'SPAM' | 'HAM' | null;
  confidence: number | null;
  class_probabilities: Record<string, number>;
  suspicious_phrases: string[];
  detected_language: string;
  urls: string[];
  model_version: string | null;
  note?: string;
  confidence_note: string;
};
type AuthContextValue = {
  user: User | null;
  loading: boolean;
  signIn: (email: string, password: string) => Promise<void>;
  signUp: (email: string, password: string) => Promise<string>;
  signOut: () => Promise<void>;
  apiFetch: (path: string, init?: RequestInit) => Promise<Response>;
};

const AuthContext = createContext<AuthContextValue | null>(null);

function csrfToken() {
  return document.cookie.split('; ').find((part) => part.startsWith('csrf_token='))?.split('=').slice(1).join('=') || '';
}

function HistoryView() {
  const { apiFetch } = useAuth();
  const [scans, setScans] = useState<Result[] | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    apiFetch('/api/v1/scans').then(async (response) => {
      if (!response.ok) throw new Error('Unable to load scan history.');
      setScans(await response.json() as Result[]);
    }).catch((exception) => setError(exception instanceof Error ? exception.message : 'Unable to load scan history.'));
  }, [apiFetch]);
  return <section className="section"><div className="sectionhead"><h2>Recent scan history</h2></div>{error && <div className="error">{error}</div>}<div className="panel">{scans === null ? 'Loading…' : scans.length ? scans.map((scan) => <div className="signal" key={scan.id}><a href={`/scan/${scan.id}`}>{scan.id} · {scan.verdict}</a><b>{scan.risk_score}/100</b></div>) : 'No scans recorded yet.'}</div></section>;
}

function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error('AuthProvider is missing');
  return context;
}

function AuthProvider({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshSession = useCallback(async (): Promise<Session | null> => {
    const csrf = csrfToken();
    if (!csrf) return null;
    const response = await fetch(`${API}/api/v1/auth/refresh`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'X-CSRF-Token': decodeURIComponent(csrf) },
    });
    if (!response.ok) return null;
    const next = await response.json() as Session;
    setSession(next);
    return next;
  }, []);

  useEffect(() => {
    refreshSession().catch(() => setSession(null)).finally(() => setLoading(false));
  }, [refreshSession]);

  const signIn = useCallback(async (email: string, password: string) => {
    const response = await fetch(`${API}/api/v1/auth/login`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    if (!response.ok) throw new Error(AUTH_ERROR);
    setSession(await response.json() as Session);
  }, []);

  const signUp = useCallback(async (email: string, password: string) => {
    const response = await fetch(`${API}/api/v1/auth/signup`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    if (!response.ok) throw new Error('Unable to create an account. Please review the details and try again.');
    const data = await response.json() as { message: string };
    return data.message;
  }, []);

  const apiFetch = useCallback(async (path: string, init: RequestInit = {}) => {
    const send = (token: string | null) => {
      const headers = new Headers(init.headers);
      if (token) headers.set('Authorization', `Bearer ${token}`);
      return fetch(`${API}${path}`, { ...init, headers, credentials: 'include' });
    };
    let response = await send(session?.access_token || null);
    if (response.status === 401 && session) {
      const refreshed = await refreshSession();
      if (refreshed) response = await send(refreshed.access_token);
      else setSession(null);
    }
    return response;
  }, [refreshSession, session]);

  const signOut = useCallback(async () => {
    try {
      if (session) {
        const sendLogout = (token: string | null) => {
          const headers = new Headers();
          if (token) headers.set('Authorization', `Bearer ${token}`);
          const csrf = csrfToken();
          if (csrf) headers.set('X-CSRF-Token', decodeURIComponent(csrf));
          return fetch(`${API}/api/v1/auth/logout`, {
            method: 'POST',
            credentials: 'include',
            headers,
          });
        };
        let response = await sendLogout(session.access_token || null);
        if (response.status === 401) {
          const refreshed = await refreshSession();
          if (refreshed) {
            response = await sendLogout(refreshed.access_token);
          }
        }
      }
    } catch {
      // Clear client session even if the logout endpoint is unreachable
    } finally {
      document.cookie = 'csrf_token=; Max-Age=0; path=/; SameSite=Strict';
      setSession(null);
    }
  }, [refreshSession, session]);

  const value = useMemo(() => ({
    user: session?.user || null, loading, signIn, signUp, signOut, apiFetch,
  }), [session, loading, signIn, signUp, signOut, apiFetch]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

function safeInternalPath(destination: string | null) {
  if (!destination || !destination.startsWith('/') || destination.startsWith('//') || destination.includes('\\')) return '/';
  try {
    const url = new URL(destination, window.location.origin);
    if (url.origin !== window.location.origin) return '/';
    const allowed = url.pathname === '/' || url.pathname === '/history' || url.pathname === '/dashboard' || url.pathname === '/admin' || url.pathname === '/benchmark'
      || /^\/scan\/[0-9a-f]{32}$/i.test(url.pathname);
    return allowed ? `${url.pathname}${url.search}${url.hash}` : '/';
  } catch {
    return '/';
  }
}

function Router() {
  const { user, loading } = useAuth();
  const [path, setPath] = useState(window.location.pathname);
  useEffect(() => {
    const update = () => setPath(window.location.pathname);
    window.addEventListener('popstate', update);
    return () => window.removeEventListener('popstate', update);
  }, []);
  const navigate = useCallback((destination: string, replace = false) => {
    if (replace) window.history.replaceState(null, '', destination);
    else window.history.pushState(null, '', destination);
    setPath(window.location.pathname);
  }, []);

  if (path === '/login' || path === '/signup') {
    return <AuthView mode={path === '/signup' ? 'signup' : 'login'} onNavigate={navigate} />;
  }
  return (
    <ProtectedRoute loading={loading} user={user} path={path}>
      {path === '/admin' && user?.role !== 'admin'
        ? <AccessDenied onNavigate={navigate} />
        : <Desk path={path} user={user!} onNavigate={navigate} />}
    </ProtectedRoute>
  );
}

function ProtectedRoute({ loading, user, path, children }: {
  loading: boolean; user: User | null; path: string; children: React.ReactNode;
}) {
  useEffect(() => {
    if (!loading && !user) {
      const destination = safeInternalPath(`${path}${window.location.search}${window.location.hash}`);
      window.location.replace(`/login?next=${encodeURIComponent(destination)}`);
    }
  }, [loading, path, user]);
  if (loading || !user) return <div className="auth-loading">Checking access…</div>;
  return <>{children}</>;
}

function AuthView({ mode, onNavigate }: { mode: 'login' | 'signup'; onNavigate: (path: string, replace?: boolean) => void }) {
  const { signIn, signUp, user } = useAuth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const isSignup = mode === 'signup';
  const checks = [
    { label: '12 or more characters', valid: password.length >= 12 },
    { label: 'Uppercase letter', valid: /\p{Lu}/u.test(password) },
    { label: 'Lowercase letter', valid: /\p{Ll}/u.test(password) },
    { label: 'Number', valid: /\p{N}/u.test(password) },
    { label: 'Symbol', valid: /[^\p{L}\p{N}]/u.test(password) },
  ];
  const emailValid = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 128;
  const passwordValid = checks.every((check) => check.valid);
  const strength = checks.filter((check) => check.valid).length;

  useEffect(() => {
    if (mode === 'login' && new URLSearchParams(window.location.search).get('registered') === '1') {
      setNotice('Sign-up does not confirm whether an account was created. If sign-in fails, this email may already be registered (use its existing password) or sign-up may be temporarily limited; wait 5 minutes before retrying.');
    }
    if (user) onNavigate(safeInternalPath(new URLSearchParams(window.location.search).get('next')), true);
  }, [mode, onNavigate, user]);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError('');
    setNotice('');
    if (!emailValid) {
      setError('Enter a valid email address.');
      return;
    }
    if (isSignup && !passwordValid) {
      setError('Choose a password that meets all the strength requirements.');
      return;
    }
    if (!password || password.length > 128) {
      setError('Enter a password of up to 128 characters.');
      return;
    }
    setBusy(true);
    try {
      if (isSignup) {
        await signUp(email, password);
        setPassword('');
        const next = new URLSearchParams(window.location.search).get('next');
        onNavigate(`/login?registered=1${next ? `&next=${encodeURIComponent(safeInternalPath(next))}` : ''}`, true);
      } else {
        await signIn(email, password);
        onNavigate(safeInternalPath(new URLSearchParams(window.location.search).get('next')), true);
      }
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : AUTH_ERROR);
    } finally {
      setBusy(false);
    }
  }

  function switchMode() {
    onNavigate(`/${isSignup ? 'login' : 'signup'}${window.location.search}`, true);
    setError('');
    setNotice('');
  }

  return (
    <main className="auth-shell">
      <a className="auth-brand" href="/" onClick={(event) => event.preventDefault()}>
        <ShieldCheck size={26} /><span>Phishing Detection</span>
      </a>
      <section className="auth-card">
        <div className="auth-eyebrow">ACCESS CONTROL / AUTHENTICATE</div>
        <h1>{isSignup ? 'Create your account.' : 'Welcome back.'}</h1>
        <p className="auth-subtitle">
          {isSignup ? 'Set up secure access to your screening desk.' : 'Sign in to continue to your screening desk.'}
        </p>
        <div className="auth-tabs" role="tablist" aria-label="Authentication options">
          <button type="button" className={!isSignup ? 'selected' : ''} onClick={() => !isSignup || switchMode()}>Sign In</button>
          <button type="button" className={isSignup ? 'selected' : ''} onClick={() => isSignup || switchMode()}>Create Account</button>
        </div>
        <form onSubmit={submit} noValidate>
          <label htmlFor="auth-email">Email address</label>
          <input
            id="auth-email"
            autoComplete="email"
            type="email"
            maxLength={128}
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            placeholder="you@example.com"
            aria-invalid={!!email && !emailValid}
          />
          {email.length > 0 && !emailValid && <div className="field-note">Enter a valid email address.</div>}
          <label htmlFor="auth-password">Password</label>
          <div className="password-input">
            <input
              id="auth-password"
              autoComplete={isSignup ? 'new-password' : 'current-password'}
              type={showPassword ? 'text' : 'password'}
              maxLength={128}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              placeholder={isSignup ? 'Create a strong password' : 'Enter your password'}
            />
            <button type="button" className="password-toggle" onClick={() => setShowPassword((value) => !value)} aria-label={showPassword ? 'Hide password' : 'Show password'}>
              {showPassword ? <EyeOff size={17} /> : <Eye size={17} />}
            </button>
          </div>
          {isSignup && (
            <div className="strength-meter" aria-live="polite">
              <div className="strength-bars">{checks.map((check, index) => <i key={check.label} className={index < strength ? 'filled' : ''} />)}</div>
              <div className="strength-list">
                {checks.map((check) => <span className={check.valid ? 'valid' : ''} key={check.label}>{check.valid ? '✓' : '○'} {check.label}</span>)}
              </div>
            </div>
          )}
          {error && <div className="error auth-error" role="alert">{error}</div>}
          {notice && <div className="success auth-success" role="status">{notice}</div>}
          <button className="auth-submit" type="submit" disabled={busy}>
            {busy ? 'Please wait…' : isSignup ? 'Create account' : 'Sign in'} <ArrowRight size={17} />
          </button>
        </form>
        <div className="auth-footnote"><ShieldCheck size={15} /> Protected access for PhishGuard users</div>
      </section>
      <p className="auth-legal">PHISHGUARD · DIGITAL TRUST SCREENING DESK</p>
    </main>
  );
}

function Desk({ path, user, onNavigate }: { path: string; user: User; onNavigate: (path: string) => void }) {
  const { apiFetch, signOut } = useAuth();
  const [url, setUrl] = useState('');
  const [text, setText] = useState('');
  const [emailFile, setEmailFile] = useState<File | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<Result | null>(null);
  const [loadedDatasetSample, setLoadedDatasetSample] = useState<LoadedDatasetSample | null>(null);
  const [qrDownloadMessage, setQrDownloadMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const [signingOut, setSigningOut] = useState(false);
  const [error, setError] = useState('');
  const [feedbackMessage, setFeedbackMessage] = useState('');
  const [feedbackBusy, setFeedbackBusy] = useState(false);
  const view = path === '/dashboard' ? 'dashboard' : path === '/history' ? 'history' : path === '/admin' ? 'admin' : path === '/benchmark' ? 'benchmark' : 'desk';
  const scanMatch = path.match(/^\/scan\/([0-9a-f]{32})$/i);

  useEffect(() => {
    if (path !== '/' || !loadedDatasetSample) return;
    window.requestAnimationFrame(() => {
      document.getElementById('workbench')?.scrollIntoView({ behavior: 'smooth' });
      const target = loadedDatasetSample.modality === 'urls' || loadedDatasetSample.modality === 'domains'
        ? 'website-url'
        : loadedDatasetSample.modality === 'messages'
          ? 'message'
          : loadedDatasetSample.modality === 'emails'
            ? 'email-browse'
            : 'artifact-browse';
      document.getElementById(target)?.focus();
    });
  }, [path, loadedDatasetSample]);

  function loadDatasetSampleIntoDesk(sample: BenchmarkSample, downloadStatus = '') {
    if (sample.modality === 'urls' || sample.modality === 'domains') {
      setUrl(sample.url);
      setText('');
      setEmailFile(null);
      setFile(null);
    } else if (sample.modality === 'messages') {
      setText(sample.text);
      setUrl('');
      setFile(null);
      if (sample.email_attachment?.eml_content) {
        setEmailFile(
          new File([sample.email_attachment.eml_content], sample.email_attachment.filename, {
            type: 'message/rfc822',
          }),
        );
      } else {
        setEmailFile(null);
      }
    } else if (sample.modality === 'emails') {
      setUrl('');
      setText('');
      setFile(null);
      setEmailFile(
        new File([sample.eml_content], sample.filename, {
          type: 'message/rfc822',
        }),
      );
    } else {
      setUrl('');
      setText('');
      setEmailFile(null);
      setFile(null);
    }
    setResult(null);
    setError('');
    setFeedbackMessage('');
    setLoadedDatasetSample(sample);
    setQrDownloadMessage(downloadStatus);
    onNavigate('/');
  }

  async function downloadQrImage(sample: QrSample) {
    const response = await apiFetch(`/api/benchmark/qr/sample/${encodeURIComponent(sample.id)}/image`);
    if (!response.ok) {
      let detail = '';
      try {
        const payload = await response.json() as ApiErrorResponse;
        detail = payload.detail || '';
      } catch {
        detail = '';
      }
      throw new Error(detail || `Could not download QR image (${response.status}).`);
    }
    const image = await response.blob();
    if (image.type !== 'image/png') {
      throw new Error('The QR image endpoint returned an unexpected file type.');
    }
    const objectUrl = URL.createObjectURL(image);
    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = sample.download_filename;
    anchor.click();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  }

  async function retryQrDownload(sample: QrSample) {
    setQrDownloadMessage('Preparing the QR PNG download…');
    try {
      await downloadQrImage(sample);
      setQrDownloadMessage(`Download triggered for ${sample.download_filename}. If the browser blocked it, allow downloads and retry.`);
    } catch (exception) {
      setQrDownloadMessage(exception instanceof Error ? exception.message : 'QR PNG download failed.');
    }
  }

  function setScreeningFile(value: File | null) {
    setFile(value);
    if (
      value
      && loadedDatasetSample?.modality === 'qr_codes'
      && value.name.toLowerCase() !== loadedDatasetSample.download_filename.toLowerCase()
    ) {
      setLoadedDatasetSample(null);
      setQrDownloadMessage('');
    }
  }

  useEffect(() => {
    if (!scanMatch) return;
    apiFetch(`/api/v1/scans/${scanMatch[1]}`).then(async (response) => {
      if (!response.ok) throw new Error(response.status === 404 ? 'Scan not found.' : 'Unable to load scan.');
      setResult(await response.json() as Result);
    }).catch((exception) => setError(exception instanceof Error ? exception.message : 'Unable to load scan.'));
  }, [apiFetch, scanMatch?.[1]]);

  async function scan() {
    setBusy(true);
    setError('');
    setResult(null);
    try {
      let response: Response;
      if (file || emailFile) {
        const formData = new FormData();
        if (file && !emailFile && !url && !text) {
          formData.append('file', file);
          response = await apiFetch('/api/v1/scan/logo', { method: 'POST', body: formData });
        } else if (emailFile && !file && !url && !text) {
          formData.append('file', emailFile);
          response = await apiFetch('/api/v1/scan/eml', { method: 'POST', body: formData });
        } else {
          if (file) formData.append('file', file);
          if (emailFile) formData.append('email_file', emailFile);
          if (url) formData.append('url', url);
          if (text) formData.append('text', text);
          response = await apiFetch('/api/v1/scan/multimodal', { method: 'POST', body: formData });
        }
      } else {
        response = await apiFetch('/api/v1/scan/unified', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: url || null, text: text || null }),
        });
      }
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || 'Scan failed.');
      setResult(data as Result);
      onNavigate(`/scan/${data.id}`);
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : 'Could not connect to API.');
    } finally {
      setBusy(false);
    }
  }

  async function download(pathname: string, filename: string) {
    const response = await apiFetch(pathname);
    if (!response.ok) {
      setError('Unable to export this scan.');
      return;
    }
    const objectUrl = URL.createObjectURL(await response.blob());
    const anchor = document.createElement('a');
    anchor.href = objectUrl;
    anchor.download = filename;
    anchor.click();
    URL.revokeObjectURL(objectUrl);
  }

  async function submitFeedback(note: string) {
    if (!result) return;
    setFeedbackBusy(true);
    try {
      const response = await apiFetch('/api/v1/feedback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scan_id: result.id, note }),
      });
      setFeedbackMessage(response.ok ? 'Feedback submitted for analyst review.' : 'Could not submit feedback.');
    } catch (exception) {
      setFeedbackMessage(exception instanceof Error ? exception.message : 'Could not submit feedback.');
    } finally {
      setFeedbackBusy(false);
    }
  }

  function clearLoadedDatasetSample() {
    if (loadedDatasetSample?.modality === 'urls' || loadedDatasetSample?.modality === 'domains') setUrl('');
    if (loadedDatasetSample?.modality === 'messages') {
      setText('');
      setEmailFile(null);
    }
    if (loadedDatasetSample?.modality === 'emails') setEmailFile(null);
    setLoadedDatasetSample(null);
    setQrDownloadMessage('');
  }

  return (
    <>
      <nav>
        <div className="brand"><ShieldCheck /><b>Phishing Detection</b></div>
        <div className="navlinks">
          <button className={view === 'desk' ? 'light' : ''} onClick={() => onNavigate('/')}><House size={16} /> Screening Desk</button>
          <button className={view === 'history' ? 'light' : ''} onClick={() => onNavigate('/history')}><History size={16} /> Scan history</button>
          <button className={view === 'dashboard' ? 'light' : ''} onClick={() => onNavigate('/dashboard')}><ChartNoAxesColumn size={16} /> Dashboard</button>
          <button className={view === 'benchmark' ? 'light' : ''} onClick={() => onNavigate('/benchmark')}>Benchmark</button>
          {user.role === 'admin' && <button className={view === 'admin' ? 'light' : ''} onClick={() => onNavigate('/admin')}>Admin</button>}
          <button
            className="light user-menu"
            disabled={signingOut}
            onClick={() => {
              if (signingOut) return;
              setSigningOut(true);
              void signOut()
                .then(() => {
                  window.location.replace('/login');
                })
                .catch((exception) => {
                  setError(exception instanceof Error ? exception.message : 'Sign out failed.');
                })
                .finally(() => {
                  setSigningOut(false);
                });
            }}
            title={`Sign out ${user.email}`}
          >
            <LogOut size={16} /> {signingOut ? 'Signing out…' : 'Sign out'}
          </button>
        </div>
      </nav>
      <main>
        {error && view !== 'desk' && <div className="error" role="alert">{error}</div>}
        {view === 'desk' && (scanMatch
          ? <ScanResult result={result} error={error} datasetSample={loadedDatasetSample} onFeedback={submitFeedback} feedbackBusy={feedbackBusy} onDownload={download} feedbackMessage={feedbackMessage} />
          : <ScreeningDesk url={url} text={text} emailFile={emailFile} file={file} result={result} busy={busy} error={error} datasetSample={loadedDatasetSample} qrDownloadMessage={qrDownloadMessage} onDownloadQrSample={retryQrDownload} clearDatasetSample={clearLoadedDatasetSample} setUrl={(value) => { setUrl(value); if ((loadedDatasetSample?.modality === 'urls' || loadedDatasetSample?.modality === 'domains') && value !== url) setLoadedDatasetSample(null); }} setText={(value) => { setText(value); if (loadedDatasetSample?.modality === 'messages' && value !== text) setLoadedDatasetSample(null); }} setEmailFile={setEmailFile} setFile={setScreeningFile} scan={scan} onFeedback={submitFeedback} feedbackBusy={feedbackBusy} onDownload={download} feedbackMessage={feedbackMessage} />)}
        {view === 'dashboard' && <Dashboard />}
        {view === 'history' && <HistoryView />}
        {view === 'benchmark' && <BenchmarkView onLoadSample={loadDatasetSampleIntoDesk} onDownloadQrSample={downloadQrImage} />}
        {view === 'admin' && <AdminView />}
        <footer>PHISHGUARD · DIGITAL TRUST SCREENING DESK <span>Screening is not a guarantee of safety.</span></footer>
      </main>
    </>
  );
}

function ScreeningDesk(props: {
  url: string; text: string; emailFile: File | null; file: File | null; result: Result | null; busy: boolean; error: string;
  datasetSample: LoadedDatasetSample | null;
  qrDownloadMessage: string;
  onDownloadQrSample: (sample: QrSample) => void;
  clearDatasetSample: () => void;
  setUrl: (value: string) => void; setText: (value: string) => void; setEmailFile: (value: File | null) => void; setFile: (value: File | null) => void;
  scan: () => void; onFeedback: (note: string) => void; feedbackBusy: boolean; onDownload: (path: string, file: string) => void; feedbackMessage: string;
}) {
  const { url, text, emailFile, file, result, busy, error, datasetSample, qrDownloadMessage, onDownloadQrSample, clearDatasetSample, setUrl, setText, setEmailFile, setFile, scan, onFeedback, feedbackBusy, onDownload, feedbackMessage } = props;
  const [dragOver, setDragOver] = useState(false);
  const [fileSelectionError, setFileSelectionError] = useState('');
  const [emailSelectionError, setEmailSelectionError] = useState('');
  const [filePreview, setFilePreview] = useState('');

  useEffect(() => {
    if (!file || file.name.toLowerCase().endsWith('.eml')) {
      setFilePreview('');
      return;
    }
    const preview = URL.createObjectURL(file);
    setFilePreview(preview);
    return () => URL.revokeObjectURL(preview);
  }, [file]);

  function chooseEmailArtifact(candidate: File | undefined) {
    setEmailSelectionError('');
    if (!candidate) return;
    if (!/\.eml$/i.test(candidate.name)) {
      setEmailSelectionError('Choose an .eml email file.');
      return;
    }
    setEmailFile(candidate);
  }

  function chooseArtifact(candidate: File | undefined) {
    setFileSelectionError('');
    if (!candidate) return;
    if (!/\.(?:png|jpe?g|webp)$/i.test(candidate.name)) {
      setFileSelectionError('Choose a PNG, JPG, or WEBP image file.');
      return;
    }
    setFile(candidate);
  }

  return (
    <>
      <section className="hero">
        <div>
          <div className="eyebrow"><i /> DIGITAL TRUST / SCREENING DESK</div>
          <h1>Phishing<br />detection.</h1>
          <p className="lead">A careful first check for suspicious links, messages and brand impersonation.</p>
          <div className="actions">
            <button onClick={() => document.getElementById('workbench')?.scrollIntoView({ behavior: 'smooth' })}>Check a URL <ArrowRight size={17} /></button>
            <button className="outline" onClick={() => { document.getElementById('message')?.focus(); document.getElementById('workbench')?.scrollIntoView({ behavior: 'smooth' }); }}>Analyze message</button>
          </div>
          <small>Screening signals are a starting point, not proof of safety.</small>
        </div>
        <div className="visual">
          <div className="tag">01 INSPECT / VERIFY</div>
          <div className="illustration"><ShieldCheck size={88} strokeWidth={1.1} /><div className="orbit">PAUSE · CHECK · VERIFY</div></div>
          <div className="caption">Pause before sharing sensitive information</div>
        </div>
      </section>
      <section id="workbench" className="section">
        <div className="sectionhead"><div><div className="eyebrow">CHOOSE A CHECK</div><h2>Start with what you have.</h2></div><span className="counter">01 — 03</span></div>
        <div className="workgrid">
          <article className="panel"><div className="number">01 / DOMAINS &amp; URLS</div><h3><Link2 /> Domains &amp; URLs</h3><label htmlFor="website-url">Paste a domain or link to inspect</label><input id="website-url" value={url} onChange={(event) => setUrl(event.target.value)} placeholder="https://example.com" />
            {datasetSample?.modality === 'urls' && <div className="screening-sample-source" role="status">
              <div><span className={`benchmark-label ${datasetSample.ground_truth}`}>{datasetSample.ground_truth}</span><b>Loaded URL dataset sample</b></div>
              <p>Loaded {datasetSample.ground_truth} URL case {datasetSample.id}.</p>
              <p><b>Original URL:</b> {datasetSample.original_url}</p>
              <p><b>Source:</b> {datasetSample.source_dataset} · <b>Original status:</b> {datasetSample.status}</p>
              <button type="button" className="outline" onClick={clearDatasetSample}>Clear loaded sample</button>
            </div>}
            {datasetSample?.modality === 'domains' && <div className="screening-sample-source" role="status">
              <div><span className={`benchmark-label ${datasetSample.ground_truth}`}>{datasetSample.ground_truth}</span><b>Loaded Domain dataset sample</b></div>
              <p>Loaded {datasetSample.ground_truth} domain case {datasetSample.id}.</p>
              <p><b>Domain:</b> {datasetSample.domain} · <b>Classification:</b> {datasetSample.classification}</p>
              {datasetSample.brand_name && <p><b>Target brand:</b> {datasetSample.brand_name}</p>}
              <p><b>Source:</b> {datasetSample.source_dataset} · <b>Verification:</b> {datasetSample.verification_status}</p>
              <button type="button" className="outline" onClick={clearDatasetSample}>Clear loaded sample</button>
            </div>}
            <p className="hint">Passive domain intelligence, URL structure, IDN homograph, and brand-reference checks.</p></article>
          <article className="panel"><div className="number">02 / MESSAGES &amp; EMAILS</div><h3><Mail /> Messages &amp; Emails</h3><label htmlFor="message">Paste message or email text</label><textarea id="message" value={text} onChange={(event) => setText(event.target.value)} placeholder="Paste an SMS, email or suspicious message…" />
            <div className="email-attachment-slot">
              <div className="email-attachment-row">
                <span className="hint">Email attachment (.eml)</span>
                <button
                  id="email-browse"
                  type="button"
                  className="outline"
                  onClick={() => document.getElementById('email-file-input')?.click()}
                >Attach .eml…</button>
                <input
                  id="email-file-input"
                  type="file"
                  accept=".eml,message/rfc822"
                  hidden
                  onChange={(event) => {
                    chooseEmailArtifact(event.target.files?.[0]);
                    event.currentTarget.value = '';
                  }}
                />
              </div>
              {emailSelectionError && <p className="error" role="alert">{emailSelectionError}</p>}
              {emailFile && <div className="artifact-selected" aria-live="polite">
                <div><b>Attached email</b><span>{emailFile.name} · {(emailFile.size / 1024).toFixed(1)} KB</span></div>
                <button type="button" className="outline" onClick={() => setEmailFile(null)}>Remove .eml</button>
              </div>}
            </div>
            {datasetSample?.modality === 'messages' && <div className="screening-sample-source" role="status">
              <div><span className={`benchmark-label ${datasetSample.ground_truth}`}>{datasetSample.ground_truth}</span><b>Loaded message + email pair</b></div>
              <p><b>Sample ID:</b> {datasetSample.id} · <b>Original label:</b> {datasetSample.original_label}</p>
              <p><b>Phishing type:</b> {datasetSample.phishing_type} · <b>Severity:</b> {datasetSample.severity}</p>
              {datasetSample.email_attachment && (
                <p><b>Matched email:</b> {datasetSample.email_attachment.filename} ({datasetSample.email_attachment.subject}) · auth: {datasetSample.email_attachment.authentication_status}</p>
              )}
              <p><b>Source:</b> {datasetSample.source_dataset}</p>
              <button type="button" className="outline" onClick={clearDatasetSample}>Clear loaded sample</button>
            </div>}
            {datasetSample?.modality === 'emails' && <div className="screening-sample-source" role="status">
              <div><span className={`benchmark-label ${datasetSample.ground_truth}`}>{datasetSample.ground_truth}</span><b>Loaded email dataset sample</b></div>
              <p><b>Email ID:</b> {datasetSample.id} · <b>Subject:</b> {datasetSample.subject}</p>
              <p><b>From:</b> {datasetSample.from} · <b>Auth:</b> {datasetSample.authentication_status}</p>
              <p><b>Source:</b> {datasetSample.source_dataset}</p>
              <button type="button" className="outline" onClick={clearDatasetSample}>Clear loaded sample</button>
            </div>}
            <p className="hint">English, Tamil and Tanglish scam cues plus EML header/SPF/DKIM/DMARC inspection.</p></article>
          <article
            className={`panel artifact-panel ${dragOver ? 'drag-over' : ''}`}
            onDragOver={(event) => { event.preventDefault(); setDragOver(true); }}
            onDragLeave={(event) => {
              const nextTarget = event.relatedTarget;
              if (!(nextTarget instanceof Node) || !event.currentTarget.contains(nextTarget)) setDragOver(false);
            }}
            onDrop={(event) => {
              event.preventDefault();
              setDragOver(false);
              if (event.dataTransfer.files.length > 1) {
                setFileSelectionError('Drop one file at a time.');
                return;
              }
              chooseArtifact(event.dataTransfer.files[0]);
            }}
          >
            <div className="number">03 / LOGOS &amp; QR CODES</div><h3><ImageIcon /> Logos &amp; QR Codes</h3>
            <div className="artifact-dropzone" aria-label="File drop area">
              <span>Drop a logo or QR image here</span>
              <span className="hint">PNG · JPG · WEBP</span>
              <button
                id="artifact-browse"
                type="button"
                className="outline"
                onClick={() => document.getElementById('artifact-file-input')?.click()}
              >Browse…</button>
              <input
                id="artifact-file-input"
                type="file"
                accept="image/png,image/jpeg,image/webp"
                hidden
                onChange={(event) => {
                  chooseArtifact(event.target.files?.[0]);
                  event.currentTarget.value = '';
                }}
              />
            </div>
            {fileSelectionError && <p className="error" role="alert">{fileSelectionError}</p>}
            {file && <div className="artifact-selected" aria-live="polite">
              <div><b>Selected image</b><span>{file.name} · {(file.size / 1024).toFixed(1)} KB</span></div>
              <button type="button" className="outline" onClick={() => setFile(null)}>Remove file</button>
              {filePreview && <img src={filePreview} alt={`Preview of ${file.name}`} />}
            </div>}
            {datasetSample?.modality === 'qr_codes' && <div className="screening-sample-source" role="status">
              <div><span className={`benchmark-label ${datasetSample.ground_truth}`}>{datasetSample.ground_truth}</span><b>Loaded QR dataset sample</b></div>
              <p>Sample ID: {datasetSample.id} · Category: {datasetSample.category}</p>
              <p><b>Dataset payload:</b></p><pre>{datasetSample.decoded_payload}</pre>
              <p><b>Dataset status:</b> {datasetSample.verification_status} · <b>Source:</b> {datasetSample.source}</p>
              <p className="hint">This dataset is synthetic-generated; its Genuine/Malicious label is test ground truth, not verification of a real destination.</p>
              <button type="button" className="outline" onClick={() => onDownloadQrSample(datasetSample)}>Download current QR PNG</button>
              {qrDownloadMessage && <p role="status">{qrDownloadMessage}</p>}
              <button type="button" className="outline" onClick={clearDatasetSample}>Clear dataset sample details</button>
            </div>}
            <p className="hint">Image metadata, perceptual hash and QR decoding where supported. QR URLs are analyzed as text only and are never opened.</p>
          </article>
        </div>
        <div className="scanrow"><button disabled={busy || (!url && !text && !file && !emailFile)} onClick={scan}>{busy ? 'Screening…' : 'Run screening'} <ArrowRight size={17} /></button>{emailFile && <span>{emailFile.name}</span>}{file && <span>{file.name}</span>}</div>
        {error && <div className="error">{error}</div>}
      </section>
      {result && <ResultSection result={result} datasetSample={datasetSample} onFeedback={onFeedback} feedbackBusy={feedbackBusy} onDownload={onDownload} feedbackMessage={feedbackMessage} />}
    </>
  );
}

function ScanResult({ result, error, datasetSample, onFeedback, feedbackBusy, onDownload, feedbackMessage }: {
  result: Result | null; error: string; datasetSample: LoadedDatasetSample | null; onFeedback: (note: string) => void; feedbackBusy: boolean;
  onDownload: (path: string, file: string) => void; feedbackMessage: string;
}) {
  if (error) return <section className="section"><div className="error">{error}</div></section>;
  if (!result) return <section className="section">Loading scan…</section>;
  return <ResultSection result={result} datasetSample={datasetSample} onFeedback={onFeedback} feedbackBusy={feedbackBusy} onDownload={onDownload} feedbackMessage={feedbackMessage} />;
}

function ResultSection({ result, datasetSample, onFeedback, feedbackBusy, onDownload, feedbackMessage }: {
  result: Result; datasetSample: LoadedDatasetSample | null; onFeedback: (note: string) => void; feedbackBusy: boolean; onDownload: (path: string, file: string) => void; feedbackMessage: string;
}) {
  const [feedbackNote, setFeedbackNote] = useState('');
  return (
    <section className="section">
      <div className="sectionhead"><div><div className="eyebrow">SCREENING RESULT</div><h2>Signals, not assumptions.</h2></div><span className="counter mono">{result.id.slice(0, 10)}</span></div>
      <div className="result">
        <div>
          <div className={`verdict ${result.verdict}`}>
            {result.verdict === 'PHISHING'
              ? 'PHISHING · FAKE / MALICIOUS'
              : result.verdict === 'SAFE'
                ? 'SAFE · GENUINE'
                : result.verdict}
          </div>
          <strong className="score">{result.risk_score}<small>/100</small></strong>
          <p>Risk category: <b>{result.risk_category || 'UNCLASSIFIED'}</b></p>
          <p>{result.ml_attribution ? 'Combined risk confidence (not calibrated)' : 'Heuristic confidence (not calibrated)'}: {Math.round(result.confidence * 100)}%</p>
          {result.confidence_basis && <p className="hint">{result.confidence_basis}</p>}
          {!!result.recommended_actions?.length && <div className="recommendations">
            <h3>Recommended actions</h3>
            {result.recommended_actions.map((action) => <p key={action}>{action}</p>)}
          </div>}
          {result.verdict === 'SAFE' && <p className="hint">Matched genuine domain/email verification signals with no malicious indicators.</p>}
          {result.verdict === 'UNVERIFIED' && <p className="hint">No strong risk indicators were found. No live threat-intelligence check is configured, so this link is unverified—not confirmed safe.</p>}
          <label className="feedback-label" htmlFor={`feedback-${result.id}`}>Report a possible false positive</label>
          <textarea id={`feedback-${result.id}`} value={feedbackNote} maxLength={1000} placeholder="What evidence appears incorrect?" onChange={(event) => setFeedbackNote(event.target.value)} />
          <button className="outline" disabled={feedbackBusy || !feedbackNote.trim()} onClick={() => onFeedback(feedbackNote.trim())}>{feedbackBusy ? 'Submitting…' : 'Submit analyst feedback'}</button>
          <button className="light" onClick={() => onDownload(`/api/v1/scans/${result.id}/report.pdf`, `phishguard-${result.id}.pdf`)}><Download size={16} /> Export PDF</button>
          <button className="light" onClick={() => onDownload(`/api/v1/scans/${result.id}`, `scan-${result.id}.json`)}>Download JSON</button>
          {feedbackMessage && <p className="hint" role="status">{feedbackMessage}</p>}
        </div>
        <div className="signals">
          <h3>Explainable signals</h3>
          {result.signals.length ? result.signals.map((signal, index) => <div className="signal" key={index}><span>{signal.label}</span><b>+{signal.points}</b></div>) : <p>No risk signals triggered by this screening.</p>}
          {result.links?.length ? <p className="hint">Extracted links: {result.links.join(', ')}</p> : null}
          {result.ml_attribution?.available && <div className="ml-attribution">
            <h3>ML attribution · separate from rules</h3>
            <p><b>{result.ml_attribution.predicted_label}</b> · {Math.round((result.ml_attribution.confidence || 0) * 100)}% model confidence</p>
            <p className="hint">Model version: {result.ml_attribution.model_version}. Confidence is not proof of safety.</p>
            {Object.entries(result.ml_attribution.class_probabilities).map(([label, probability]) => <div className="signal" key={label}><span>{label} probability</span><b>{(probability * 100).toFixed(1)}%</b></div>)}
            {result.ml_attribution.suspicious_phrases.length > 0 && <p className="hint">Matched phrases: {result.ml_attribution.suspicious_phrases.join(', ')}</p>}
          </div>}
        </div>
      </div>
      {!!result.cross_modal?.relationships.length && <div className="panel cross-modal">
        <h3>Cross-modal context</h3>
        {result.cross_modal.relationships.map((finding, index) => <div className="signal" key={`${finding.brand}-${finding.url}-${index}`}>
          <span>{finding.explanation}<small className="hint">Reference: {finding.reference_status}; contextual evidence only, not a confirmed impersonation.</small></span>
          <b>{finding.brand}</b>
        </div>)}
      </div>}
      {(result.url_analyses?.length ? result.url_analyses : result.url_analysis ? [result.url_analysis] : [])
        .map((analysis, index) => <UrlAnalysisCard key={`${analysis.input_url}-${index}`} analysis={analysis} model={index === 0 ? result.url_model : undefined} />)}
      {result.email?.headers && <div className="panel visual-evidence">
        <h3>Email header &amp; authentication evidence</h3>
        <div className="signal"><span>Subject</span><b>{result.email.headers.subject || '—'}</b></div>
        <div className="signal"><span>From / Reply-To</span><b>{result.email.headers.from || '—'}{result.email.headers.reply_to ? ` → ${result.email.headers.reply_to}` : ''}</b></div>
        <div className="signal"><span>SPF / DKIM / DMARC</span><b>{`${(result.email.headers.spf || 'unknown').toUpperCase()} · ${(result.email.headers.dkim || 'unknown').toUpperCase()} · ${(result.email.headers.dmarc || 'unknown').toUpperCase()}`}</b></div>
      </div>}
      {result.visual && <div className="panel visual-evidence">
        <h3>Image and QR evidence</h3>
        <div className="signal"><span>Image format / dimensions</span><b>{result.visual.format || 'Unknown'} · {result.visual.size?.join(' × ') || '—'}</b></div>
        <div className="signal"><span>Perceptual hash</span><b>{result.visual.phash || 'Unavailable'}</b></div>
        <div className="signal"><span>QR decoding</span><b>{result.visual.qr_decode_status || 'Unavailable'}{result.visual.qr_decoder ? ` · ${result.visual.qr_decoder}` : ''}</b></div>
        {!result.visual.qr_payloads?.length && <div className="signal"><span>Decoded QR payload</span><b>None detected</b></div>}
        {result.visual.qr_payloads?.map((payload, index) => <div className="qr-decoded-payload" key={`payload-${index}`}>
          <b>Decoded payload {index + 1}</b><pre>{payload}</pre>
        </div>)}
        {result.visual.qr_analysis?.map((item, index) => <div className="signal" key={`${item.type}-${index}`}>
          <span>{item.type === 'upi_payment_request' ? `UPI recipient: ${item.payee_name || item.payee_vpa || 'not supplied'} · ${item.amount || 'amount not supplied'} ${item.currency || ''}` : item.note}</span>
          <b>{item.status}</b>
        </div>)}
        <p className="hint">No QR URL was opened and no payment was initiated. A decoded recipient is not independently verified.</p>
      </div>}
      {datasetSample?.modality === 'qr_codes' && <div className="panel qr-dataset-comparison">
        <h3>Independent screening vs. dataset label</h3>
        <div className="signal"><span>Dataset ground truth</span><b>{datasetSample.ground_truth}</b></div>
        <div className="signal"><span>PhishGuard screening verdict</span><b>{result.verdict}</b></div>
        <div className="signal"><span>Dataset category</span><b>{datasetSample.category}</b></div>
        <p className="hint">The supplied dataset is synthetic-generated and marked unverified. Its label was not passed into the scanner; a PhishGuard verdict is an independent heuristic result, not proof of safety or maliciousness.</p>
      </div>}
      {datasetSample?.modality === 'domains' && <div className="panel qr-dataset-comparison">
        <h3>Independent screening vs. dataset label</h3>
        <div className="signal"><span>Dataset ground truth</span><b>{datasetSample.ground_truth} ({datasetSample.classification})</b></div>
        <div className="signal"><span>PhishGuard screening verdict</span><b>{result.verdict}</b></div>
        <div className="signal"><span>Dataset source</span><b>{datasetSample.source_dataset}</b></div>
      </div>}
      {!!result.evidence?.length && <details className="panel evidence-details">
        <summary>Evidence by source ({result.evidence.length})</summary>
        {result.evidence.map((item, index) => <div className="signal" key={`${item.source}-${index}`}>
          <span><b className="evidence-source">{item.source}</b> {item.url ? `${item.url} — ` : ''}{item.label}</span>
          {typeof item.points === 'number' && <b>+{item.points}</b>}
        </div>)}
      </details>}
    </section>
  );
}

function UrlAnalysisCard({ analysis, model }: { analysis: UrlAnalysis; model?: Result['url_model'] }) {
  const structure = analysis.structure || {};
  const brand = analysis.brand_match;
  const brandRecord = brand?.match;
  const checks = analysis.active_checks || {};
  const displayName = (value: string) => value.replace(/_/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());
  return (
    <div className="url-analysis">
      <div className="sectionhead"><div><div className="eyebrow">PASSIVE URL INSPECTION</div><h2>Domain authenticity details</h2></div><span className="badge">{analysis.risk_policy?.verdict || 'UNVERIFIED'}</span></div>
      <p className="hint">Only URL text and local reference data were analyzed. No site was visited; unchecked signals are not evidence of safety.</p>
      {!analysis.valid && <div className="error">This URL could not be fully analyzed.</div>}
      <div className="url-facts">
        <div className="panel"><div className="eyebrow">REGISTERED DOMAIN</div><strong>{analysis.registered_domain || 'Unavailable'}</strong><p>Submitted host: <span className="mono">{analysis.original_domain || '—'}</span></p></div>
        <div className="panel"><div className="eyebrow">BRAND REFERENCE</div><strong>{brandRecord?.brand || displayName(brand?.status || 'unknown')}</strong><p>{brandRecord?.official_domain ? `Reference: ${brandRecord.official_domain}` : 'No configured official-domain match.'}</p><p className="hint">{brandRecord?.reference_status || 'Bundled reference records are unverified.'}</p></div>
        <div className="panel"><div className="eyebrow">IDN / PUNYCODE</div><strong>{analysis.idn?.idna_valid === false ? 'IDNA invalid' : analysis.idn?.has_punycode ? 'Punycode present' : 'No Punycode label'}</strong><p className="mono">{analysis.ascii_punycode_domain || '—'}</p><p>{analysis.idn?.scripts?.length ? `Scripts: ${analysis.idn.scripts.join(', ')}` : 'No non-Latin script detected.'}</p></div>
      </div>
      {analysis.domain_intelligence && <DomainIntelligenceCard intel={analysis.domain_intelligence} />}
      {brand?.reasons?.map((reason) => <div className="signal" key={reason}><span>{reason}</span></div>)}
      {(analysis.idn?.confusable_characters?.length || analysis.idn?.bidi_control_characters?.length) ? <div className="panel"><h3>Unicode warnings</h3>{[...(analysis.idn.confusable_characters || []), ...(analysis.idn.bidi_control_characters || [])].map((item) => <div className="signal" key={`${item.codepoint}-${item.name}`}><span>{item.name} ({item.codepoint})</span><b>{item.character}</b></div>)}<p className="hint">{analysis.idn?.confusable_coverage}</p></div> : null}
      <div className="panel"><h3>URL structure</h3><div className="url-structure">{Object.entries(structure).map(([key, value]) => <div className="signal" key={key}><span>{displayName(key)}</span><b>{typeof value === 'boolean' ? (value ? 'Yes' : 'No') : String(value)}</b></div>)}</div></div>
      {!!analysis.similar_domains?.length && <div className="panel"><h3>Closest configured brand similarities</h3>{analysis.similar_domains.slice(0, 5).map((match) => <div className="signal" key={`${match.brand}-${match.official_domain}`}><span>{match.candidate_label || match.brand} resembles {match.brand} · {match.algorithm}</span><b>{match.similarity_percent}%</b></div>)}</div>}
      <div className="panel"><h3>Live checks</h3><div className="url-structure">{Object.entries(checks).map(([key, check]) => <div className="signal" key={key}><span>{displayName(key)}</span><b>{displayName(check.status)}</b></div>)}</div><p className="hint">RDAP, DNS, TLS, redirects, website behavior and threat-intelligence providers are currently not queried.</p></div>
      <div className="panel"><h3>URL model</h3>{model?.available ? <><p><b>{model.predicted_label}</b> · {Math.round((model.confidence || 0) * 100)}% model confidence</p><p className="hint">Version {model.model_version}. {model.note}</p></> : <p className="hint">{model?.note || 'No operator-trained URL model is installed; no ML result was inferred.'}</p>}</div>
    </div>
  );
}

function Dashboard() {
  const { apiFetch } = useAuth();
  const [data, setData] = useState<Record<string, number> | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    apiFetch('/api/v1/stats').then(async (response) => {
      if (!response.ok) throw new Error('Unable to load dashboard.');
      setData(await response.json());
    }).catch((exception) => setError(exception instanceof Error ? exception.message : 'Unable to load dashboard.'));
  }, [apiFetch]);
  return <section className="section"><div className="sectionhead"><h2>Threat intelligence overview</h2></div>{error && <div className="error">{error}</div>}<div className="kpis">{['total', 'phishing', 'suspicious', 'unverified'].map((key) => <div className="panel" key={key}><div className="eyebrow">{key.toUpperCase()} SCANS</div><strong>{data?.[key] ?? '—'}</strong></div>)}<p className="hint">No scan is verified safe. False-positive rate requires adjudicated labelled feedback. No real-world ML metrics are claimed.</p></div></section>;
}

type SampleModality = 'domains' | 'urls' | 'messages' | 'emails' | 'logos' | 'qr_codes';
type BenchmarkGroup = 'domains_urls' | 'messages_emails' | 'logos_qr';
type SampleLabel = 'genuine' | 'fake';
type BenchmarkScope = 'all_available_modalities' | BenchmarkGroup;
type EmailSample = {
  id: string;
  modality: 'emails';
  filename: string;
  subject: string;
  from: string;
  reply_to?: string;
  authentication_status: string;
  ground_truth: 'genuine' | 'fake';
  phishing_type: string;
  severity: string;
  source_dataset: string;
  eml_content: string;
};
type MessageSample = {
  id: string;
  modality: 'messages';
  text: string;
  label: 0 | 1;
  original_label: string | number;
  ground_truth: 'genuine' | 'untrusted';
  phishing_type: string;
  severity: string;
  confidence: number | string;
  source_dataset: string;
  email_attachment?: EmailSample | null;
};
type UrlSample = {
  id: string;
  modality: 'urls';
  url: string;
  original_url: string;
  status: 0 | 1;
  ground_truth: 'genuine' | 'fake';
  source_dataset: string;
};
type QrSample = {
  id: string;
  modality: 'qr_codes';
  ground_truth: 'genuine' | 'malicious';
  main_label: 'genuine' | 'malicious';
  category: string;
  payload_type: string;
  decoded_payload: string;
  verification_status: string;
  source: string;
  is_real_world_malware: string;
  notes: string;
  source_dataset: string;
  image_url: string;
  download_filename: string;
};
type DomainSample = {
  id: string;
  modality: 'domains';
  domain: string;
  url: string;
  ground_truth: 'genuine' | 'fake';
  classification: string;
  brand_name?: string | null;
  legitimate_domain?: string | null;
  verification_status: string;
  source_dataset: string;
};
type BenchmarkSample = MessageSample | UrlSample | QrSample | DomainSample | EmailSample;
type LoadedDatasetSample =
  | Pick<MessageSample, 'modality' | 'id' | 'original_label' | 'ground_truth' | 'phishing_type' | 'severity' | 'confidence' | 'source_dataset' | 'email_attachment'>
  | Pick<UrlSample, 'modality' | 'id' | 'original_url' | 'status' | 'ground_truth' | 'url' | 'source_dataset'>
  | QrSample
  | DomainSample
  | EmailSample;
type BenchmarkResult = {
  total_samples: number;
  correct_predictions: number;
  incorrect_predictions: number;
  true_positives: number;
  true_negatives: number;
  false_positives: number;
  false_negatives: number;
  accuracy: number | null;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  confusion_matrix: { labels: string[]; values: number[][] };
  per_modality: Partial<Record<SampleModality, {
    evaluated: number;
    accuracy: number | null;
    configured: boolean;
  }>>;
  not_configured_modalities: SampleModality[];
  not_evaluated_modalities?: SampleModality[];
};
type ApiErrorResponse = { detail?: string; code?: string };
type BenchmarkModalitiesResponse = { modalities: { modality: SampleModality; configured: boolean }[] };
type BenchmarkCountsResponse = {
  modalities: Partial<Record<SampleModality, {
    genuine: number;
    untrusted?: number;
    fake?: number;
    malicious?: number;
    sampled_genuine?: number;
    sampled_fake?: number;
  }>>;
};
type BenchmarkApiFetch = AuthContextValue['apiFetch'];

let benchmarkUsedIdsBySelection: Record<string, string[]> = {};

class BenchmarkApiError extends Error {
  constructor(message: string, readonly status: number, readonly code?: string) {
    super(message);
    this.name = 'BenchmarkApiError';
  }
}

async function benchmarkResponse<T>(response: Response): Promise<T> {
  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    if (!response.ok) {
      throw new BenchmarkApiError('The benchmark API is not connected yet.', response.status);
    }
    throw new Error('The benchmark API returned an invalid response.');
  }
  if (!response.ok) {
    const error = payload && typeof payload === 'object' ? payload as ApiErrorResponse : {};
    const message = error.detail === 'Not Found'
      ? 'The benchmark API is not connected yet.'
      : error.detail || 'The benchmark request failed.';
    throw new BenchmarkApiError(message, response.status, error.code);
  }
  if (!payload || typeof payload !== 'object') {
    throw new Error('The benchmark API returned an invalid response.');
  }
  return payload as T;
}

function createBenchmarkApi(apiFetch: BenchmarkApiFetch) {
  return {
    getModalities: async () => benchmarkResponse<BenchmarkModalitiesResponse>(
      await apiFetch('/api/benchmark/modalities'),
    ),
    getCounts: async () => benchmarkResponse<BenchmarkCountsResponse>(
      await apiFetch('/api/benchmark/counts'),
    ),
    getSample: async (modality: 'messages', label: 'genuine' | 'untrusted', excludeIds: string[]) => {
      const query = new URLSearchParams({ modality, label });
      if (excludeIds.length) query.set('exclude_ids', excludeIds.join(','));
      return benchmarkResponse<MessageSample>(
        await apiFetch(`/api/benchmark/sample?${query.toString()}`),
      );
    },
    getUrlSample: async (label: 'genuine' | 'fake', excludeIds: string[]) => {
      const query = new URLSearchParams({ modality: 'url', label });
      if (excludeIds.length) query.set('exclude_ids', excludeIds.join(','));
      return benchmarkResponse<UrlSample>(
        await apiFetch(`/api/samples/next?${query.toString()}`),
      );
    },
    getDomainSample: async (label: 'genuine' | 'fake', excludeIds: string[]) => {
      const query = new URLSearchParams({ label });
      if (excludeIds.length) query.set('exclude_ids', excludeIds.join(','));
      return benchmarkResponse<DomainSample>(
        await apiFetch(`/api/benchmark/domain/sample?${query.toString()}`),
      );
    },
    getEmailSample: async (label: 'genuine' | 'fake', excludeIds: string[]) => {
      const query = new URLSearchParams({ label });
      if (excludeIds.length) query.set('exclude_ids', excludeIds.join(','));
      return benchmarkResponse<EmailSample>(
        await apiFetch(`/api/benchmark/email/sample?${query.toString()}`),
      );
    },
    getQrSample: async (label: 'genuine' | 'malicious', excludeIds: string[]) => {
      const query = new URLSearchParams({ label });
      if (excludeIds.length) query.set('exclude_ids', excludeIds.join(','));
      return benchmarkResponse<QrSample>(
        await apiFetch(`/api/benchmark/qr/sample?${query.toString()}`),
      );
    },
    getQrImage: (sampleId: string) =>
      apiFetch(`/api/benchmark/qr/sample/${encodeURIComponent(sampleId)}/image`),
    evaluate: async (scope: BenchmarkScope) => benchmarkResponse<BenchmarkResult>(
      await apiFetch('/api/benchmark/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope }),
      }),
    ),
  };
}

const BENCHMARK_GROUPS: { value: BenchmarkGroup; label: string }[] = [
  { value: 'domains_urls', label: 'Domains & URLs' },
  { value: 'messages_emails', label: 'Messages & Emails' },
  { value: 'logos_qr', label: 'Logos & QR Codes' },
];

const BENCHMARK_MODALITIES: { value: SampleModality; label: string }[] = [
  { value: 'domains', label: 'Domains' },
  { value: 'urls', label: 'URLs' },
  { value: 'messages', label: 'Messages' },
  { value: 'emails', label: 'Emails' },
  { value: 'logos', label: 'Logos' },
  { value: 'qr_codes', label: 'QR Codes' },
];

const groupName = (group: BenchmarkGroup) =>
  BENCHMARK_GROUPS.find((item) => item.value === group)?.label || group;
const modalityName = (modality: SampleModality) =>
  BENCHMARK_MODALITIES.find((item) => item.value === modality)?.label || modality;

function BenchmarkView({
  onLoadSample,
  onDownloadQrSample,
}: {
  onLoadSample: (sample: BenchmarkSample, downloadStatus?: string) => void;
  onDownloadQrSample: (sample: QrSample) => Promise<void>;
}) {
  const { apiFetch } = useAuth();
  const benchmarkApi = useMemo(() => createBenchmarkApi(apiFetch), [apiFetch]);
  const [group, setGroup] = useState<BenchmarkGroup>('domains_urls');
  const [label, setLabel] = useState<SampleLabel>('genuine');
  const [scope, setScope] = useState<BenchmarkScope>('all_available_modalities');
  const [counts, setCounts] = useState<BenchmarkCountsResponse['modalities']>({});
  const [sample, setSample] = useState<BenchmarkSample | null>(null);
  const [metrics, setMetrics] = useState<BenchmarkResult | null>(null);
  const [usedIdsBySelection, setUsedIdsBySelection] = useState(benchmarkUsedIdsBySelection);
  const [busy, setBusy] = useState<'sample' | 'benchmark' | ''>('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [sequenceEnded, setSequenceEnded] = useState(false);
  const [availabilityState, setAvailabilityState] = useState<'loading' | 'ready' | 'unavailable'>('loading');
  const [availabilityMessage, setAvailabilityMessage] = useState('');
  const [configuredModalities, setConfiguredModalities] = useState<SampleModality[]>([]);

  useEffect(() => {
    let active = true;
    Promise.allSettled([benchmarkApi.getModalities(), benchmarkApi.getCounts()]).then((results) => {
      if (!active) return;
      const [modalitiesResult, countsResult] = results;
      if (modalitiesResult.status === 'fulfilled') {
        setConfiguredModalities(
          modalitiesResult.value.modalities.filter((item) => item.configured).map((item) => item.modality),
        );
      } else {
        setAvailabilityMessage('Benchmark API is not reachable; dataset availability cannot be confirmed yet.');
      }
      if (countsResult.status === 'fulfilled') setCounts(countsResult.value.modalities);
      setAvailabilityState(
        modalitiesResult.status === 'fulfilled' && countsResult.status === 'fulfilled' ? 'ready' : 'unavailable',
      );
    });
    return () => { active = false; };
  }, [benchmarkApi]);

  async function loadNextSample(overrideUsed?: Record<string, string[]>) {
    const activeUsed = overrideUsed || usedIdsBySelection;
    setBusy('sample');
    setError('');
    setNotice('');
    setSequenceEnded(false);
    try {
      let data: BenchmarkSample;
      let trackKey: string;
      let expectedTruth: string = label;

      if (group === 'domains_urls') {
        const domKey = `domains:${label}`;
        const urlKey = `urls:${label}`;
        const domUsed = activeUsed[domKey] || [];
        const urlUsed = activeUsed[urlKey] || [];
        const domReady = configuredModalities.includes('domains') || !!counts.domains;
        const urlReady = configuredModalities.includes('urls') || !!counts.urls;

        const preferDomain = domReady && (!urlReady || domUsed.length <= urlUsed.length);
        if (preferDomain) {
          try {
            data = await benchmarkApi.getDomainSample(label, domUsed);
            trackKey = domKey;
          } catch (err) {
            if (urlReady && err instanceof BenchmarkApiError && err.status === 404) {
              data = await benchmarkApi.getUrlSample(label, urlUsed);
              trackKey = urlKey;
            } else {
              throw err;
            }
          }
        } else {
          data = await benchmarkApi.getUrlSample(label, urlUsed);
          trackKey = urlKey;
        }
      } else if (group === 'messages_emails') {
        const msgLabel = label === 'genuine' ? 'genuine' : 'untrusted';
        expectedTruth = msgLabel;
        trackKey = `messages:${msgLabel}`;
        data = await benchmarkApi.getSample('messages', msgLabel, activeUsed[trackKey] || []);
      } else {
        const qrLabel = label === 'genuine' ? 'genuine' : 'malicious';
        expectedTruth = qrLabel;
        trackKey = `qr_codes:${qrLabel}`;
        data = await benchmarkApi.getQrSample(qrLabel, activeUsed[trackKey] || []);
      }

      setSample(data);
      const nextUsedIds = {
        ...activeUsed,
        [trackKey]: [...(activeUsed[trackKey] || []), data.id],
      };
      benchmarkUsedIdsBySelection = nextUsedIds;
      setUsedIdsBySelection(nextUsedIds);

      if (data.ground_truth !== expectedTruth) {
        setError('The returned sample label does not match the selected label. The sample was not displayed.');
        setSample(null);
      } else {
        let downloadStatus = '';
        if (data.modality === 'qr_codes') {
          try {
            await onDownloadQrSample(data);
            downloadStatus = `Download triggered for ${data.download_filename}. If it did not appear, use Download current QR PNG below.`;
          } catch (exception) {
            downloadStatus = `Automatic download failed: ${exception instanceof Error ? exception.message : 'unknown error'}. Use Download current QR PNG below.`;
          }
        }
        onLoadSample(data, downloadStatus);
      }
    } catch (exception) {
      if (exception instanceof BenchmarkApiError && exception.message === 'The benchmark API is not connected yet.') {
        setNotice(`${groupName(group)} sample API is not connected yet.`);
      } else if (exception instanceof BenchmarkApiError && (exception.code === 'sample_sequence_exhausted' || exception.status === 404)) {
        setNotice('You have reached the end of this sample sequence.');
        setSequenceEnded(true);
      } else {
        setError(exception instanceof Error ? exception.message : `Unable to load a ${groupName(group)} sample.`);
      }
    } finally {
      setBusy('');
    }
  }

  async function runBenchmark() {
    setBusy('benchmark');
    setError('');
    setMetrics(null);
    setNotice('');
    setSequenceEnded(false);
    if (scope === 'logos_qr') {
      setNotice('Logos & QR Codes samples can be screened individually in 03 / LOGOS & QR CODES; no trained image/QR classifier is installed for automated benchmark metrics.');
      setBusy('');
      return;
    }
    setNotice('');
    try {
      setMetrics(await benchmarkApi.evaluate(scope));
    } catch (exception) {
      setError(exception instanceof BenchmarkApiError && exception.message === 'The benchmark API is not connected yet.'
        ? 'Benchmark evaluation API is not connected yet. No metrics were generated.'
        : exception instanceof Error ? exception.message : 'Benchmark evaluation failed. No metrics were generated.');
    } finally {
      setBusy('');
    }
  }

  function updateSelection(nextGroup: BenchmarkGroup, nextLabel: SampleLabel) {
    setGroup(nextGroup);
    setLabel(nextLabel);
    setSample(null);
    setNotice('');
    setError('');
    setSequenceEnded(false);
  }

  const metricValue = (value: number | null | undefined) => typeof value === 'number' ? `${(value * 100).toFixed(1)}%` : '—';

  const groupMetricSummary = (targetGroup: BenchmarkGroup) => {
    if (!metrics) return 'Not evaluated';
    if (targetGroup === 'domains_urls') {
      const parts = [metrics.per_modality.domains, metrics.per_modality.urls].filter(Boolean) as { evaluated: number; accuracy: number | null }[];
      if (!parts.length) return 'Configured · train URL model or check domain DB';
      const totalEval = parts.reduce((acc, item) => acc + item.evaluated, 0);
      const weightedAcc = parts.reduce((acc, item) => acc + (item.accuracy || 0) * item.evaluated, 0) / (totalEval || 1);
      return `${totalEval.toLocaleString()} evaluated · ${metricValue(weightedAcc)} accuracy`;
    }
    if (targetGroup === 'messages_emails') {
      const parts = [metrics.per_modality.messages, metrics.per_modality.emails].filter(Boolean) as { evaluated: number; accuracy: number | null }[];
      if (!parts.length) return 'Train message classifier to evaluate';
      const totalEval = parts.reduce((acc, item) => acc + item.evaluated, 0);
      const weightedAcc = parts.reduce((acc, item) => acc + (item.accuracy || 0) * item.evaluated, 0) / (totalEval || 1);
      return `${totalEval.toLocaleString()} evaluated · ${metricValue(weightedAcc)} accuracy`;
    }
    return configuredModalities.includes('qr_codes')
      ? 'Configured · screen individually in 03 / LOGOS & QR CODES'
      : 'Not configured';
  };

  return (
    <section className="section benchmark-view">
      <div className="benchmark-steps" aria-label="Benchmark workflow">
        <span><b>01</b> Submit artifacts</span><i>→</i>
        <span><b>02</b> Analyze independently</span><i>→</i>
        <span><b>03</b> Correlate evidence</span><i>→</i>
        <span><b>04</b> Review one report</span>
      </div>
      <article className="panel benchmark-panel">
        <div className="eyebrow">DATASET BENCHMARK</div>
        <h2>Load a labeled sample or run evaluation</h2>
        <p className="hint">Core artifact groups: Domains &amp; URLs, Messages &amp; Emails (message samples auto-attach matching Genuine/Fake .eml files), and Logos &amp; QR Codes.</p>
        {error && <div className="error" role="alert">{error}</div>}
        <div className="benchmark-controls">
          <div className="benchmark-field">
            <label htmlFor="benchmark-modality">Sample modality</label>
            <select id="benchmark-modality" value={group} onChange={(event) => updateSelection(event.target.value as BenchmarkGroup, label)}>
              {BENCHMARK_GROUPS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
            </select>
          </div>
          <div className="benchmark-field">
            <label htmlFor="benchmark-label">Sample label</label>
            <select id="benchmark-label" value={label} onChange={(event) => updateSelection(group, event.target.value as SampleLabel)}>
              <option value="genuine">Genuine</option>
              <option value="fake">Fake / Malicious</option>
            </select>
          </div>
          <div className="benchmark-field">
            <label htmlFor="benchmark-scope">Benchmark scope</label>
            <select id="benchmark-scope" value={scope} onChange={(event) => {
              setScope(event.target.value as BenchmarkScope);
              setMetrics(null);
              setNotice('');
            }}>
              <option value="all_available_modalities">All Available Modalities</option>
              {BENCHMARK_GROUPS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
            </select>
          </div>
          <div className="benchmark-actions">
            <button className="outline" disabled={busy !== ''} onClick={() => void loadNextSample()}>{busy === 'sample' ? 'Loading…' : 'Load Next Sample'}</button>
            <button disabled={busy !== ''} onClick={() => void runBenchmark()}>{busy === 'benchmark' ? 'Running…' : 'Run Benchmark'}</button>
          </div>
        </div>
        {group === 'domains_urls' && <p className="benchmark-availability" role="status">
          {availabilityState === 'loading' ? 'Checking Domains & URLs datasets…'
            : (counts.domains || counts.urls)
              ? `Domains & URLs · ${counts.domains ? `${counts.domains.genuine.toLocaleString()} genuine / ${(counts.domains.fake || 0).toLocaleString()} fake domains` : 'domains unavailable'} · ${counts.urls ? `${counts.urls.genuine.toLocaleString()} genuine / ${(counts.urls.fake || 0).toLocaleString()} fake URLs` : 'URLs unavailable'}`
              : availabilityMessage || 'Domains & URLs dataset counts are unavailable.'}
        </p>}
        {group === 'messages_emails' && <p className="benchmark-availability" role="status">
          {availabilityState === 'loading' ? 'Checking Messages & Emails datasets…'
            : counts.messages
              ? `Messages & Emails · ${counts.messages.genuine.toLocaleString()} genuine · ${(counts.messages.untrusted || 0).toLocaleString()} fake messages & matched .eml files`
              : availabilityMessage || 'Messages & Emails dataset counts are unavailable.'}
        </p>}
        {group === 'logos_qr' && <p className="benchmark-availability" role="status">
          {availabilityState === 'loading' ? 'Checking Logos & QR Codes dataset…'
            : counts.qr_codes
              ? `Logos & QR Codes · ${counts.qr_codes.genuine.toLocaleString()} Genuine · ${(counts.qr_codes.malicious || 0).toLocaleString()} Malicious QR samples (PhishGuard_QR_Dataset_2000.zip)`
              : configuredModalities.includes('qr_codes')
                ? 'Logos & QR Codes dataset is configured, but its counts are unavailable.'
                : 'Logos & QR Codes dataset is not configured on the backend yet.'}
        </p>}
        {notice && <div className="benchmark-notice" role="status">
          <span>{notice}</span>
          {sequenceEnded && <button className="outline" disabled={busy !== ''} onClick={() => {
            const restartedIds = {
              ...benchmarkUsedIdsBySelection,
              ...(group === 'domains_urls'
                ? { [`domains:${label}`]: [], [`urls:${label}`]: [] }
                : group === 'messages_emails'
                  ? { [`messages:${label === 'genuine' ? 'genuine' : 'untrusted'}`]: [] }
                  : { [`qr_codes:${label === 'genuine' ? 'genuine' : 'malicious'}`]: [] }),
            };
            benchmarkUsedIdsBySelection = restartedIds;
            setUsedIdsBySelection(restartedIds);
            setSample(null);
            void loadNextSample(restartedIds);
          }}>Restart sample sequence</button>}
        </div>}
      </article>

      {sample && <article className="panel benchmark-preview">
        <div className="sectionhead">
          <div><div className="eyebrow">SAMPLE PREVIEW</div><h2>{modalityName(sample.modality)}</h2></div>
          <span className={`benchmark-label ${sample.ground_truth}`}>{sample.ground_truth}</span>
        </div>
        {sample.modality === 'messages' ? <>
          <div className="benchmark-metadata">
            <span><b>Sample ID</b>{sample.id}</span>
            <span><b>Ground truth</b><strong className={`benchmark-label ${sample.ground_truth}`}>{sample.ground_truth}</strong></span>
            <span><b>Original label</b>{sample.original_label}</span>
            <span><b>Phishing type</b>{sample.phishing_type}</span>
            <span><b>Severity</b>{sample.severity}</span>
            <span><b>Dataset confidence</b>{String(sample.confidence)}</span>
            <span><b>Dataset source</b>{sample.source_dataset}</span>
          </div>
          <h3>Message content</h3><pre>{sample.text}</pre>
        </> : sample.modality === 'urls' ? <>
          <div className="benchmark-metadata">
            <span><b>Sample ID</b>{sample.id}</span>
            <span><b>Original status</b>{sample.status}</span>
            <span><b>Original URL</b>{sample.original_url}</span>
            <span><b>Dataset source</b>{sample.source_dataset}</span>
          </div>
          <h3>Normalized URL</h3><pre>{sample.url}</pre>
        </> : sample.modality === 'domains' ? <>
          <div className="benchmark-metadata">
            <span><b>Sample ID</b>{sample.id}</span>
            <span><b>Classification</b>{sample.classification}</span>
            <span><b>Target brand</b>{sample.brand_name || '—'}</span>
            <span><b>Dataset source</b>{sample.source_dataset}</span>
            <span><b>Verification</b>{sample.verification_status}</span>
          </div>
          <h3>Domain / Screening URL</h3><pre>{sample.url}</pre>
        </> : sample.modality === 'emails' ? <>
          <div className="benchmark-metadata">
            <span><b>Sample ID</b>{sample.id}</span>
            <span><b>Filename</b>{sample.filename}</span>
            <span><b>Subject</b>{sample.subject}</span>
            <span><b>Authentication</b>{sample.authentication_status}</span>
            <span><b>Dataset source</b>{sample.source_dataset}</span>
          </div>
          <h3>EML preview</h3><pre>{sample.eml_content}</pre>
        </> : <>
          <div className="benchmark-metadata">
            <span><b>Sample ID</b>{sample.id}</span>
            <span><b>Category</b>{sample.category}</span>
            <span><b>Payload type</b>{sample.payload_type}</span>
            <span><b>Source</b>{sample.source}</span>
            <span><b>Verification</b>{sample.verification_status}</span>
          </div>
          <h3>Dataset payload</h3><pre>{sample.decoded_payload}</pre>
        </>}
      </article>}

      {metrics && <section className="benchmark-results" aria-live="polite">
        <div className="sectionhead"><div><div className="eyebrow">EVALUATION RESULTS</div><h2>Benchmark report</h2></div><span className="counter">{metrics.total_samples} SAMPLES</span></div>
        <div className="kpis benchmark-kpis">
          {[
            ['Total evaluated', metrics.total_samples],
            ['Correct', metrics.correct_predictions],
            ['Incorrect', metrics.incorrect_predictions],
            ['True positives', metrics.true_positives],
            ['True negatives', metrics.true_negatives],
            ['False positives', metrics.false_positives],
            ['False negatives', metrics.false_negatives],
            ['Accuracy', metricValue(metrics.accuracy)],
            ['Precision', metricValue(metrics.precision)],
            ['Recall', metricValue(metrics.recall)],
            ['F1-score', metricValue(metrics.f1)],
          ].map(([title, value]) => <div className="panel" key={title}><div className="eyebrow">{title}</div><strong>{value}</strong></div>)}
        </div>
        <div className="panel benchmark-confusion">
          <h3>Confusion matrix</h3>
          <table>
            <thead><tr><th>Ground truth / Prediction</th>{metrics.confusion_matrix.labels.map((name) => <th key={name}>{name}</th>)}</tr></thead>
            <tbody>{metrics.confusion_matrix.labels.map((name, rowIndex) => <tr key={name}>
              <th>{name}</th>{metrics.confusion_matrix.values[rowIndex]?.map((value, columnIndex) => <td key={`${rowIndex}-${columnIndex}`}>{value}</td>)}
            </tr>)}</tbody>
          </table>
        </div>
        <div className="panel benchmark-per-modality">
          <h3>Per-group performance</h3>
          {BENCHMARK_GROUPS.map(({ value, label: name }) => (
            <div className="signal" key={value}>
              <span>{name}</span>
              <b>{groupMetricSummary(value)}</b>
            </div>
          ))}
        </div>
      </section>}
    </section>
  );
}

function AdminView() {
  const { apiFetch } = useAuth();
  const [accounts, setAccounts] = useState<number | null>(null);
  const [error, setError] = useState('');
  const [size, setSize] = useState(1000);
  const [seed, setSeed] = useState(42);
  const [busy, setBusy] = useState('');
  const [status, setStatus] = useState('Ready');
  const [dataset, setDataset] = useState<Record<string, unknown> | null>(null);
  const [metrics, setMetrics] = useState<MlMetrics | null>(null);
  const [matrixUrl, setMatrixUrl] = useState('');
  const [testMessage, setTestMessage] = useState('');
  const [prediction, setPrediction] = useState<MlPrediction | null>(null);

  useEffect(() => {
    Promise.all([
      apiFetch('/api/v1/admin').then(async (response) => {
        if (!response.ok) throw new Error('Admin access denied.');
        const data = await response.json() as { accounts: number };
        setAccounts(data.accounts);
      }),
      apiFetch('/api/v1/ml/metrics').then(async (response) => {
        if (!response.ok) throw new Error('Unable to load model metrics.');
        const data = await response.json() as MlMetrics;
        if (data.dataset) setDataset(data.dataset);
        if (data.available) setMetrics(data);
      }),
    ]).catch((exception) => setError(exception instanceof Error ? exception.message : 'Unable to load admin view.'));
  }, [apiFetch]);

  useEffect(() => {
    let activeUrl = '';
    if (metrics?.available === false || !metrics?.model_version) {
      setMatrixUrl('');
      return;
    }
    apiFetch('/api/v1/ml/confusion-matrix').then(async (response) => {
      if (!response.ok) return;
      activeUrl = URL.createObjectURL(await response.blob());
      setMatrixUrl(activeUrl);
    }).catch(() => setMatrixUrl(''));
    return () => {
      if (activeUrl) URL.revokeObjectURL(activeUrl);
    };
  }, [apiFetch, metrics?.model_version]);

  async function runOperation(operation: 'generate-dataset' | 'train' | 'evaluate') {
    setBusy(operation);
    setError('');
    setStatus(operation === 'generate-dataset' ? 'Generating dataset…' : operation === 'train' ? 'Training classifier…' : 'Evaluating held-out test set…');
    try {
      const response = await apiFetch(`/api/v1/ml/${operation}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(operation === 'generate-dataset' ? { count: size, seed } : { seed }),
      });
      const data = await response.json() as Record<string, unknown> & MlMetrics;
      if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'ML operation failed.');
      if (operation === 'generate-dataset') {
        setDataset(data);
        setMetrics(null);
        setStatus(`Generated ${String(data.row_count)} messages`);
      } else {
        setMetrics({ ...data, available: true });
        if (data.dataset && typeof data.dataset === 'object') setDataset(data.dataset as Record<string, unknown>);
        setStatus(operation === 'train' ? 'Training complete' : 'Evaluation complete');
      }
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : 'ML operation failed.');
      setStatus('Operation failed');
    } finally {
      setBusy('');
    }
  }

  async function predictTestMessage(event: React.FormEvent) {
    event.preventDefault();
    setError('');
    setPrediction(null);
    try {
      const response = await apiFetch('/api/v1/ml/predict', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: testMessage }),
      });
      const data = await response.json() as MlPrediction & { detail?: string };
      if (!response.ok) throw new Error(data.detail || 'Prediction failed.');
      setPrediction(data);
    } catch (exception) {
      setError(exception instanceof Error ? exception.message : 'Prediction failed.');
    }
  }

  const distribution = dataset?.label_distribution as Record<string, number> | undefined;
  const languages = dataset?.language_distribution as Record<string, number> | undefined;
  return (
    <section className="section ml-lab">
      <div className="sectionhead">
        <div><div className="eyebrow">ADMINISTRATION / MODEL WORKBENCH</div><h2>PhishGuard ML Dataset Lab</h2></div>
        <span className="counter">STATUS · {status.toUpperCase()}</span>
      </div>
      {error && <div className="error" role="alert">{error}</div>}
      <div className="panel lab-admin-count">Registered accounts: {accounts ?? 'Loading…'}</div>
      <div className="workgrid lab-grid">
        <article className="panel">
          <div className="number">01 / DATA</div><h3>Generate synthetic messages</h3>
          <label htmlFor="dataset-size">Dataset size</label>
          <select id="dataset-size" value={size} onChange={(event) => setSize(Number(event.target.value))}>
            {[1000, 5000, 10000].map((count) => <option key={count} value={count}>{count.toLocaleString()} messages</option>)}
          </select>
          <label htmlFor="dataset-seed">Random seed</label>
          <input id="dataset-seed" type="number" min={0} value={seed} onChange={(event) => setSeed(Number(event.target.value))} />
          <button disabled={!!busy} onClick={() => void runOperation('generate-dataset')}>Generate dataset</button>
          {dataset && <div className="lab-summary">
            <p><b>Messages:</b> {String(dataset.row_count)}</p>
            <p><b>Labels:</b> SPAM {distribution?.SPAM ?? 0} / HAM {distribution?.HAM ?? 0}</p>
            <p><b>Languages:</b> {Object.entries(languages || {}).map(([language, count]) => `${language} ${count}`).join(' · ')}</p>
            <p><b>Duplicates:</b> {String(dataset.duplicate_messages ?? 0)}</p>
          </div>}
        </article>
        <article className="panel">
          <div className="number">02 / TRAIN</div><h3>Train and evaluate</h3>
          <p className="hint">Grouped template splits prevent message-template leakage. Metrics use the independent held-out test partition.</p>
          <div className="lab-actions">
            <button disabled={!!busy} onClick={() => void runOperation('train')}>Train model</button>
            <button className="outline" disabled={!!busy || !metrics?.model_version} onClick={() => void runOperation('evaluate')}>Evaluate test set</button>
          </div>
          <p className="hint">Training status: {status}</p>
        </article>
      </div>
      {metrics?.model_version && <>
        <div className="sectionhead lab-subhead"><div><div className="eyebrow">HELD-OUT MODEL PERFORMANCE</div><h2>Test-set metrics</h2></div><span className="counter">{metrics.samples ?? 0} TEST MESSAGES</span></div>
        <div className="kpis lab-kpis">
          {(['accuracy', 'precision', 'recall', 'f1'] as const).map((metric) => <div className="panel" key={metric}>
            <div className="eyebrow">{metric.toUpperCase()}</div><strong>{typeof metrics[metric] === 'number' ? `${(metrics[metric]! * 100).toFixed(1)}%` : '—'}</strong>
          </div>)}
        </div>
        <div className="panel lab-model-info"><b>Model version:</b> {metrics.model_version}<p className="hint">{metrics.note || 'Metrics are from a held-out test set.'}</p></div>
        {matrixUrl && <div className="panel lab-matrix"><h3>Confusion matrix · held-out test set</h3><img src={matrixUrl} alt="Confusion matrix visualized from held-out test results" /></div>}
      </>}
      <div className="panel lab-predict">
        <div className="number">03 / INFERENCE</div><h3>Test a message</h3>
        <form onSubmit={(event) => void predictTestMessage(event)}>
          <label htmlFor="ml-test-message">Message text</label>
          <textarea id="ml-test-message" required maxLength={20000} value={testMessage} onChange={(event) => setTestMessage(event.target.value)} placeholder="Paste an English, Tamil or Tanglish message…" />
          <button type="submit">Predict SPAM / HAM</button>
        </form>
        {prediction && <div className="lab-prediction" aria-live="polite">
          {prediction.available ? <>
            <div className={`verdict ${prediction.predicted_label}`}>{prediction.predicted_label}</div>
            <p><b>Confidence:</b> {prediction.confidence === null ? '—' : `${(prediction.confidence * 100).toFixed(1)}%`}</p>
            <p><b>Language:</b> {prediction.detected_language} · <b>Model:</b> {prediction.model_version}</p>
            <p><b>Class probabilities:</b> {Object.entries(prediction.class_probabilities).map(([label, probability]) => `${label} ${(probability * 100).toFixed(1)}%`).join(' · ')}</p>
            {prediction.suspicious_phrases.length > 0 && <p><b>Suspicious phrases:</b> {prediction.suspicious_phrases.join(', ')}</p>}
            {prediction.urls.length > 0 && <p><b>URLs:</b> {prediction.urls.join(', ')}</p>}
          </> : <p>{prediction.note || 'The model is not available yet.'}</p>}
          <p className="hint">{prediction.confidence_note}</p>
        </div>}
      </div>
      <AdminDomainRefreshPanel apiFetch={apiFetch} />
    </section>
  );
}

function AccessDenied({ onNavigate }: { onNavigate: (path: string) => void }) {
  return <><nav><div className="brand"><ShieldCheck /><b>Phishing Detection</b></div><button onClick={() => onNavigate('/')}>Screening Desk</button></nav><main><section className="section"><div className="error">Administrator access is required for this page.</div></section></main></>;
}

createRoot(document.getElementById('root')!).render(<AuthProvider><Router /></AuthProvider>);
