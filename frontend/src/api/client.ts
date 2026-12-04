import {
  DashboardStatsResponse,
  HealthResponse,
  MemoryItemResponse,
  MemoryListResponse,
  AuditEventItemResponse,
  ThreatItemResponse,
  QuarantineReviewRequest,
  QuarantineReviewResponse,
  SimulationRequest,
  SimulationResponse,
  AuthSession,
  LoginRequest,
  TokenResponse,
} from './types';

const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api';

// ── Access token handling ───────────────────────────────────────
// The token lives only in this module's memory: never in localStorage,
// sessionStorage, cookies or the URL. A page reload requires a new login.
// The password is sent once to /auth/login and is never stored.
let accessToken: string | null = null;
let expiryTimer: ReturnType<typeof setTimeout> | null = null;
const unauthorizedListeners = new Set<() => void>();

function clearToken(): void {
  accessToken = null;
  if (expiryTimer) clearTimeout(expiryTimer);
  expiryTimer = null;
}

function notifyUnauthorized(): void {
  clearToken();
  unauthorizedListeners.forEach((listener) => listener());
}

/** Subscribe to session loss (expired, revoked or invalid token). Returns an unsubscribe function. */
export function onUnauthorized(listener: () => void): () => void {
  unauthorizedListeners.add(listener);
  return () => unauthorizedListeners.delete(listener);
}

class ApiError extends Error {
  constructor(
    public status: number,
    public statusText: string,
    message: string
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

async function request<T>(endpoint: string, options?: RequestInit): Promise<T> {
  const url = `${API_BASE}${endpoint}`;
  try {
    const res = await fetch(url, {
      ...options,
      credentials: 'omit',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
        ...(options?.headers || {}),
      },
    });

    // A rejected token ends the session everywhere in the UI.
    if (res.status === 401 && accessToken && !endpoint.startsWith('/auth/login')) {
      notifyUnauthorized();
    }

    if (!res.ok) {
      let errorDetail = res.statusText;
      try {
        const errorJson = await res.json();
        errorDetail = errorJson.detail || errorDetail;
      } catch {
        // use default statusText
      }
      throw new ApiError(res.status, res.statusText, errorDetail);
    }

    return (await res.json()) as T;
  } catch (err: any) {
    if (err instanceof ApiError) throw err;
    throw new Error(err.message || 'Network error connecting to SmritiRakshak API');
  }
}

export const api = {
  /** Exchange credentials for an in-memory access token. */
  login: async (credentials: LoginRequest): Promise<AuthSession> => {
    const token = await request<TokenResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify(credentials),
    });
    clearToken();
    accessToken = token.access_token;
    const msUntilExpiry = token.expires_at * 1000 - Date.now();
    expiryTimer = setTimeout(notifyUnauthorized, Math.max(0, msUntilExpiry));
    return { username: token.username, role: token.role, expiresAt: token.expires_at };
  },

  /** Discard the token locally. Tokens are stateless and expire server-side. */
  logout: (): void => {
    clearToken();
  },

  getHealth: () => request<HealthResponse>('/health'),

  getDashboardStats: () => request<DashboardStatsResponse>('/dashboard/stats'),

  listMemories: (params?: {
    decision?: string;
    user_id?: string;
    page?: number;
    page_size?: number;
  }) => {
    const query = new URLSearchParams();
    if (params?.decision) query.append('decision', params.decision);
    if (params?.user_id) query.append('user_id', params.user_id);
    if (params?.page) query.append('page', params.page.toString());
    if (params?.page_size) query.append('page_size', params.page_size.toString());
    const qs = query.toString();
    return request<MemoryListResponse>(`/memories${qs ? `?${qs}` : ''}`);
  },

  getMemoryDetail: (memoryId: string) =>
    request<MemoryItemResponse>(`/memories/${encodeURIComponent(memoryId)}`),

  // NOTE: There is intentionally no memory-submission helper here.
  // POST /api/memories requires a per-agent key (X-SmritiRakshak-Agent-Key),
  // which must never be shipped to or stored in browser code.

  listAuditEvents: (userId?: string) => {
    const qs = userId ? `?user_id=${encodeURIComponent(userId)}` : '';
    return request<AuditEventItemResponse[]>(`/audit-events${qs}`);
  },

  listThreats: (limit: number = 100) =>
    request<ThreatItemResponse[]>(`/threats?limit=${limit}`),

  reviewQuarantine: (memoryId: string, req: QuarantineReviewRequest) =>
    request<QuarantineReviewResponse>(
      `/quarantine/${encodeURIComponent(memoryId)}/review`,
      {
        method: 'POST',
        body: JSON.stringify(req),
      }
    ),

  simulateAttack: (req: SimulationRequest) =>
    request<SimulationResponse>('/simulate', {
      method: 'POST',
      body: JSON.stringify(req),
    }),
};
