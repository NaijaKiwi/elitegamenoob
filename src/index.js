export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // Serve static HTML files from /public for non-API requests
    if (!path.startsWith('/api/')) {
      return env.ASSETS.fetch(request);
    }

    try {
      // --- AUTH ROUTES ---
      if (path === '/api/auth/register' && method === 'POST') {
        return await handleRegister(request, env);
      }
      if (path === '/api/auth/login' && method === 'POST') {
        return await handleLogin(request, env);
      }
      if (path === '/api/auth/logout' && method === 'POST') {
        return new Response(JSON.stringify({ ok: true }), {
          headers: {
            'Content-Type': 'application/json',
            'Set-Cookie': 'token=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0'
          }
        });
      }
      if (path === '/api/auth/me' && method === 'GET') {
        const user = await getAuthUser(request, env);
        if (!user) return json({ error: 'Unauthorized' }, 401);
        return json(user);
      }

      // --- PUBLIC / PLAYER TOURNAMENT ROUTES ---
      if (path === '/api/tournaments' && method === 'GET') {
        const { results } = await env.DB.prepare(
          'SELECT * FROM tournaments ORDER BY created_at DESC'
        ).all();
        return json(results);
      }

      const tMatch = path.match(/^\/api\/tournaments\/(\d+)$/);
      if (tMatch && method === 'GET') {
        return await handleGetTournament(env, Number(tMatch[1]));
      }

      const joinMatch = path.match(/^\/api\/tournaments\/(\d+)\/join$/);
      if (joinMatch && method === 'POST') {
        const user = await getAuthUser(request, env);
        if (!user) return json({ error: 'Unauthorized' }, 401);
        return await handleJoinTournament(env, Number(joinMatch[1]), user.id);
      }

      // --- ADMIN ROUTES (Protected) ---
      if (path.startsWith('/api/admin/')) {
        const user = await getAuthUser(request, env);
        if (!user || user.role !== 'admin') {
          return json({ error: 'Forbidden: Admin access required' }, 403);
        }

        if (path === '/api/admin/tournaments' && method === 'POST') {
          const { name, max_swiss_rounds } = await request.json();
          if (!name) return json({ error: 'Tournament name is required' }, 400);
          await env.DB.prepare(
            'INSERT INTO tournaments (name, max_swiss_rounds) VALUES (?, ?)'
          ).bind(name, Number(max_swiss_rounds) || 5).run();
          return json({ ok: true }, 201);
        }

        const closeMatch = path.match(/^\/api\/admin\/tournaments\/(\d+)\/close$/);
        if (closeMatch && method === 'PATCH') {
          await env.DB.prepare(
            "UPDATE tournaments SET status = 'active' WHERE id = ?"
          ).bind(Number(closeMatch[1])).run();
          return json({ ok: true });
        }

        const roundMatch = path.match(/^\/api\/admin\/tournaments\/(\d+)\/generate-round$/);
        if (roundMatch && method === 'POST') {
          return await handleGenerateSwissRound(env, Number(roundMatch[1]));
        }

        const scoreMatch = path.match(/^\/api\/admin\/matches\/(\d+)$/);
        if (scoreMatch && method === 'PATCH') {
          return await handleUpdateMatch(request, env, Number(scoreMatch[1]));
        }
      }

      return json({ error: 'Route not found' }, 404);
    } catch (err) {
      return json({ error: err.message || 'Internal Server Error' }, 500);
    }
  }
};

// ==========================================
// HANDLERS
// ==========================================

async function handleRegister(request, env) {
  const { username, email, coc_tag, town_hall, password } = await request.json();
  if (!username || !email || !coc_tag || !password) {
    return json({ error: 'All fields are required.' }, 400);
  }

  const passwordHash = await hashPassword(password);
  try {
    await env.DB.prepare(
      'INSERT INTO users (username, email, password_hash, coc_tag, town_hall) VALUES (?, ?, ?, ?, ?)'
    ).bind(username, email, passwordHash, coc_tag, Number(town_hall) || 10).run();
    return json({ ok: true }, 201);
  } catch (e) {
    return json({ error: 'Username, email, or CoC Tag already exists.' }, 409);
  }
}

async function handleLogin(request, env) {
  const { username, password } = await request.json();
  const user = await env.DB.prepare(
    'SELECT * FROM users WHERE username = ?'
  ).bind(username).first();

  if (!user || !(await verifyPassword(password, user.password_hash))) {
    return json({ error: 'Invalid username or password.' }, 401);
  }

  const token = await signJWT(
    { id: user.id, username: user.username, role: user.role },
    env.JWT_SECRET
  );

  return new Response(JSON.stringify({ ok: true, role: user.role }), {
    headers: {
      'Content-Type': 'application/json',
      'Set-Cookie': `token=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
    }
  });
}

async function handleGetTournament(env, tournamentId) {
  const tournament = await env.DB.prepare(
    'SELECT * FROM tournaments WHERE id = ?'
  ).bind(tournamentId).first();
  if (!tournament) return json({ error: 'Tournament not found' }, 404);

  const { results: standings } = await env.DB.prepare(`
    SELECT p.*, u.username, u.coc_tag, u.town_hall
    FROM participants p
    JOIN users u ON p.user_id = u.id
    WHERE p.tournament_id = ?
    ORDER BY p.points DESC, p.stars_total DESC, p.destruction_avg DESC
  `).bind(tournamentId).all();

  const { results: matches } = await env.DB.prepare(`
    SELECT m.*, u1.username AS p1_name, u2.username AS p2_name
    FROM matches m
    JOIN users u1 ON m.player1_id = u1.id
    LEFT JOIN users u2 ON m.player2_id = u2.id
    WHERE m.tournament_id = ?
    ORDER BY m.round_number DESC, m.id ASC
  `).bind(tournamentId).all();

  return json({ tournament, standings, matches });
}

async function handleJoinTournament(env, tournamentId, userId) {
  const tournament = await env.DB.prepare(
    'SELECT status FROM tournaments WHERE id = ?'
  ).bind(tournamentId).first();

  if (!tournament) return json({ error: 'Tournament not found' }, 404);
  if (tournament.status !== 'open') return json({ error: 'Signups are closed.' }, 400);

  try {
    await env.DB.prepare(
      'INSERT INTO participants (tournament_id, user_id) VALUES (?, ?)'
    ).bind(tournamentId, userId).run();
    return json({ ok: true });
  } catch {
    return json({ error: 'You are already registered for this tournament.' }, 409);
  }
}

async function handleGenerateSwissRound(env, tournamentId) {
  const tournament = await env.DB.prepare(
    'SELECT * FROM tournaments WHERE id = ?'
  ).bind(tournamentId).first();

  if (!tournament) return json({ error: 'Tournament not found' }, 404);
  if (tournament.status === 'open') {
    return json({ error: 'Close signups before generating rounds.' }, 400);
  }
  if (tournament.current_round >= tournament.max_swiss_rounds) {
    return json({ error: 'Maximum Swiss rounds reached.' }, 400);
  }

  // Ensure previous round matches are finished
  const pending = await env.DB.prepare(
    "SELECT COUNT(*) AS count FROM matches WHERE tournament_id = ? AND status = 'pending'"
  ).bind(tournamentId).first();
  if (pending.count > 0) {
    return json({ error: 'Finish entering all scores for the current round first.' }, 400);
  }

  const { results: players } = await env.DB.prepare(`
    SELECT * FROM participants
    WHERE tournament_id = ? AND is_eliminated = 0
    ORDER BY points DESC, stars_total DESC, destruction_avg DESC
  `).bind(tournamentId).all();

  if (players.length < 2) {
    return json({ error: 'Need at least 2 active players.' }, 400);
  }

  const nextRound = tournament.current_round + 1;

  // Shuffle randomly for Round 1
  if (nextRound === 1) {
    for (let i = players.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [players[i], players[j]] = [players[j], players[i]];
    }
  }

  // Build set of previous matchups to avoid rematches
  const { results: pastMatches } = await env.DB.prepare(
    'SELECT player1_id, player2_id FROM matches WHERE tournament_id = ? AND player2_id IS NOT NULL'
  ).bind(tournamentId).all();

  const played = new Set();
  for (const m of pastMatches) {
    played.add(`${Math.min(m.player1_id, m.player2_id)}-${Math.max(m.player1_id, m.player2_id)}`);
  }

  const pool = [...players];
  const newMatches = [];
  let byeUserId = null;

  // Handle odd player count with a Bye (lowest-ranked player without a prior bye)
  if (pool.length % 2 === 1) {
    let byeIdx = -1;
    for (let i = pool.length - 1; i >= 0; i--) {
      if (!pool[i].had_bye) {
        byeIdx = i;
        break;
      }
    }
    if (byeIdx === -1) byeIdx = pool.length - 1;
    const byePlayer = pool.splice(byeIdx, 1)[0];
    byeUserId = byePlayer.user_id;
    newMatches.push({ p1: byePlayer.user_id, p2: null });
  }

  // Pair remaining players greedily from top to bottom
  while (pool.length > 0) {
    const p1 = pool.shift();
    let oppIdx = pool.findIndex(
      (p2) => !played.has(`${Math.min(p1.user_id, p2.user_id)}-${Math.max(p1.user_id, p2.user_id)}`)
    );
    if (oppIdx === -1) oppIdx = 0; // Fallback if all remaining opponents were already played
    const p2 = pool.splice(oppIdx, 1)[0];
    newMatches.push({ p1: p1.user_id, p2: p2.user_id });
  }

  // Insert matches into D1
  const stmts = [
    env.DB.prepare('UPDATE tournaments SET current_round = ? WHERE id = ?').bind(nextRound, tournamentId)
  ];

  for (const m of newMatches) {
    if (m.p2 === null) {
      stmts.push(
        env.DB.prepare(
          "INSERT INTO matches (tournament_id, round_number, player1_id, player2_id, winner_id, status) VALUES (?, ?, ?, NULL, ?, 'completed')"
        ).bind(tournamentId, nextRound, m.p1, m.p1),
        env.DB.prepare(
          'UPDATE participants SET had_bye = 1 WHERE tournament_id = ? AND user_id = ?'
        ).bind(tournamentId, m.p1)
      );
    } else {
      stmts.push(
        env.DB.prepare(
          'INSERT INTO matches (tournament_id, round_number, player1_id, player2_id) VALUES (?, ?, ?, ?)'
        ).bind(tournamentId, nextRound, m.p1, m.p2)
      );
    }
  }

  await env.DB.batch(stmts);
  if (byeUserId) await recalculateStandings(env.DB, tournamentId);

  return json({ ok: true, round: nextRound });
}

async function handleUpdateMatch(request, env, matchId) {
  const { p1_stars, p1_destruction, p2_stars, p2_destruction } = await request.json();

  const match = await env.DB.prepare('SELECT * FROM matches WHERE id = ?').bind(matchId).first();
  if (!match) return json({ error: 'Match not found' }, 404);

  let winnerId = null;
  if (p1_stars > p2_stars || (p1_stars === p2_stars && p1_destruction > p2_destruction)) {
    winnerId = match.player1_id;
  } else if (p2_stars > p1_stars || (p2_stars === p1_stars && p2_destruction > p1_destruction)) {
    winnerId = match.player2_id;
  }

  await env.DB.prepare(`
    UPDATE matches
    SET p1_stars = ?, p1_destruction = ?, p2_stars = ?, p2_destruction = ?, winner_id = ?, status = 'completed'
    WHERE id = ?
  `).bind(p1_stars, p1_destruction, p2_stars, p2_destruction, winnerId, matchId).run();

  await recalculateStandings(env.DB, match.tournament_id);
  return json({ ok: true });
}

// Recomputes all standings from completed matches so editing a score never double-counts
async function recalculateStandings(db, tournamentId) {
  const { results: participants } = await db.prepare(
    'SELECT user_id FROM participants WHERE tournament_id = ?'
  ).bind(tournamentId).all();

  const stats = new Map();
  for (const p of participants) {
    stats.set(p.user_id, { points: 0, stars: 0, destSum: 0, played: 0 });
  }

  const { results: matches } = await db.prepare(
    "SELECT * FROM matches WHERE tournament_id = ? AND status = 'completed'"
  ).bind(tournamentId).all();

  for (const m of matches) {
    const s1 = stats.get(m.player1_id);
    if (s1) {
      if (m.winner_id === m.player1_id) s1.points += 1;
      if (m.player2_id !== null) {
        s1.stars += m.p1_stars;
        s1.destSum += m.p1_destruction;
        s1.played += 1;
      }
    }
    if (m.player2_id !== null) {
      const s2 = stats.get(m.player2_id);
      if (s2) {
        if (m.winner_id === m.player2_id) s2.points += 1;
        s2.stars += m.p2_stars;
        s2.destSum += m.p2_destruction;
        s2.played += 1;
      }
    }
  }

  const stmts = [];
  for (const [userId, s] of stats.entries()) {
    const avgDest = s.played > 0 ? s.destSum / s.played : 0;
    stmts.push(
      db.prepare(`
        UPDATE participants
        SET points = ?, stars_total = ?, destruction_avg = ?, matches_played = ?
        WHERE tournament_id = ? AND user_id = ?
      `).bind(s.points, s.stars, avgDest, s.played, tournamentId, userId)
    );
  }
  if (stmts.length) await db.batch(stmts);
}

// ==========================================
// CRYPTO & AUTH HELPERS (No npm packages)
// ==========================================

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  return `${toHex(salt)}:${toHex(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  const [saltHex, hashHex] = stored.split(':');
  const salt = fromHex(saltHex);
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  return toHex(new Uint8Array(bits)) === hashHex;
}

async function signJWT(payload, secret) {
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64url(JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + 604800 }));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${header}.${body}`));
  return `${header}.${body}.${b64urlBytes(new Uint8Array(sig))}`;
}

async function getAuthUser(request, env) {
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(/token=([^;]+)/);
  if (!match) return null;

  try {
    const [header, body, sig] = match[1].split('.');
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(env.JWT_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const valid = await crypto.subtle.verify('HMAC', key, fromB64url(sig), new TextEncoder().encode(`${header}.${body}`));
    if (!valid) return null;

    const payload = JSON.parse(atob(body.replace(/-/g, '+').replace(/_/g, '/')));
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

const toHex = (arr) => [...arr].map((b) => b.toString(16).padStart(2, '0')).join('');
const fromHex = (hex) => new Uint8Array(hex.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
const b64url = (str) => btoa(str).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
const b64urlBytes = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
const fromB64url = (str) => Uint8Array.from(atob(str.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
