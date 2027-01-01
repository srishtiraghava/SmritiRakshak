import React, { useState } from 'react';
import { Lock, RefreshCw, Shield } from 'lucide-react';
import { api } from '../api/client';
import { AuthSession } from '../api/types';

interface LoginScreenProps {
  onAuthenticated: (session: AuthSession) => void;
  notice?: string | null;
}

export const LoginScreen: React.FC<LoginScreenProps> = ({ onAuthenticated, notice }) => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!username.trim() || !password) return;
    setSubmitting(true);
    setError(null);
    try {
      const session = await api.login({ username: username.trim(), password });
      setPassword('');
      onAuthenticated(session);
    } catch (err: any) {
      // Server messages are generic and never reveal whether the username exists.
      setError(err?.message || 'Sign-in failed.');
      setPassword('');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main
      id="main-content"
      className="main-content"
      style={{ display: 'grid', placeItems: 'center', minHeight: '100vh', padding: '16px' }}
    >
      <section className="panel" aria-labelledby="login-title" style={{ width: 'min(100%, 400px)' }}>
        <div className="brand-lockup" style={{ marginBottom: 18 }}>
          <span className="brand-mark" aria-hidden="true"><Shield size={19} strokeWidth={1.8} /></span>
          <div>
            <p className="brand-name">SmritiRakshak</p>
            <p className="brand-subtitle">AI memory security</p>
          </div>
        </div>

        <h1 id="login-title" className="panel-title" style={{ marginBottom: 6 }}>Sign in</h1>
        <p className="panel-description" style={{ marginBottom: 16 }}>
          Security console access requires an analyst or administrator account.
        </p>

        {notice && !error && (
          <div className="notice notice-warning" role="status" style={{ marginBottom: 14 }}>
            <Lock aria-hidden="true" />
            <span>{notice}</span>
          </div>
        )}
        {error && (
          <div className="notice notice-error" role="alert" style={{ marginBottom: 14 }}>
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} noValidate>
          <div style={{ marginBottom: 12 }}>
            <label className="field-label" htmlFor="login-username">Username</label>
            <input
              id="login-username"
              className="field"
              type="text"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              maxLength={64}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
              autoFocus
            />
          </div>
          <div style={{ marginBottom: 18 }}>
            <label className="field-label" htmlFor="login-password">Password</label>
            <input
              id="login-password"
              className="field"
              type="password"
              autoComplete="current-password"
              maxLength={1024}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
          <button
            type="submit"
            className="btn-primary"
            style={{ width: '100%', justifyContent: 'center' }}
            disabled={submitting || !username.trim() || !password}
          >
            {submitting && <RefreshCw className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />}
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
      </section>
    </main>
  );
};
