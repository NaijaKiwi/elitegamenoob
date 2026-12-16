export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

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

      // --- ADMIN & SUPERADMIN ROUTES ---
      if (path.startsWith('/api/admin/')) {
        const user = await getAuthUser(request, env);
        if (!user || (user.role !== 'admin' && user.role !== 'superadmin')) {
          return json({ error: 'Forbidden: Admin access required' }, 403);
        }

        // List all registered users
        if (path === '/api/admin/users' && method === 'GET') {
          const { results } = await env.DB.prepare(
            'SELECT id, username, email, coc_tag, town_hall, role, is_suspended, created_at FROM users ORDER BY created_at DESC'
          ).all();
          return json(results);
        }

        // Promote/Demote user between 'player' and 'admin'
        const roleMatch = path.match(/^\/api\/admin\/users\/(\d+)\/role$/);
        if (roleMatch && method === 'PATCH') {
          const targetId = Number(roleMatch[1]);
          const { role } = await request.json();
          if (role !== 'player' && role !== 'admin') {
            return json({ error: 'Invalid role.' }, 400);
          }
          if (targetId === user.id) {
            return json({ error: 'You cannot change your own role.' }, 400);
          }
          const target = await env.DB.prepare('SELECT role FROM users WHERE id = ?').bind(targetId).first();
          if (!target) return json({ error: 'User not found.' }, 404);
          if (target.role === 'superadmin') {
            return json({ error: 'Cannot modify a superadmin account.' }, 403);
          }
          await env.DB.prepare('UPDATE users SET role = ? WHERE id = ?').bind(role, targetId).run();
          return json({ ok: true });
        }

        // Suspend/Unsuspend user (SUPERADMIN ONLY)
        const suspendMatch = path.match(/^\/api\/admin\/users\/(\d+)\/suspend$/);
        if (suspendMatch && method === 'PATCH') {
          if (user.role !== 'superadmin') {
            return json({ error: 'Forbidden: Superadmin access required.' }, 403);
          }
          const targetId = Number(suspendMatch[1]);
          const { is_suspended } = await request.json();
          if (targetId === user.id) {
            return json({ error: 'You cannot suspend yourself.' }, 400);
          }
          const target = await env.DB.prepare('SELECT role FROM users WHERE id = ?').bind(targetId).first();
          if (!target) return json({ error: 'User not found.' }, 404);
          if (target.role === 'superadmin') {
            return json({ error: 'Cannot suspend a superadmin account.' }, 403);
          }
          await env.DB.prepare('UPDATE users SET is_suspended = ? WHERE id = ?')
            .bind(is_suspended ? 1 : 0, targetId).run();
          return json({ ok: true });
        }

        // Delete user (SUPERADMIN ONLY)
        const deleteUserMatch = path.match(/^\/api\/admin\/users\/(\d+)$/);
        if (deleteUserMatch && method === 'DELETE') {
          if (user.role !== 'superadmin') {
            return json({ error: 'Forbidden: Superadmin access required.' }, 403);
          }
          const targetId = Number(deleteUserMatch[1]);
          if (targetId === user.id) {
            return json({ error: 'You cannot delete yourself.' }, 400);
          }
          const target = await env.DB.prepare('SELECT role FROM users WHERE id = ?').bind(targetId).first();
          if (!target) return json({ error: 'User not found.' }, 404);
          if (target.role === 'superadmin') {
            return json({ error: 'Cannot delete a superadmin account.' }, 403);
          }
          await env.DB.batch([
            env.DB.prepare('DELETE FROM matches WHERE player1_id = ? OR player2_id = ?').bind(targetId, targetId),
            env.DB.prepare('DELETE FROM participants WHERE user_id = ?').bind(targetId),
            env.DB.prepare('DELETE FROM users WHERE id = ?').bind(targetId)
          ]);
          return json({ ok: true });
        }

        // Create tournament
        if (path === '/api/admin/tournaments' && method === 'POST') {
          const { name, max_swiss_rounds } = await request.json();
          if (!name) return json({ error: 'Tournament name is required' }, 400);
          await env.DB.prepare(
            'INSERT INTO tournaments (name, max_swiss_rounds) VALUES (?, ?)'
          ).bind(name, Number(max_swiss_rounds) || 5).run();
          return json({ ok: true }, 201);
        }

        // Close tournament signups
        const closeMatch = path.match(/^\/api\/admin\/tournaments\/(\d+)\/close$/);
        if (closeMatch && method === 'PATCH') {
          await env.DB.prepare(
            "UPDATE tournaments SET status = 'active' WHERE id = ?"
          ).bind(Number(closeMatch[1])).run();
          return json({ ok: true });
        }

        // Delete tournament and all its matches/signups
        const delTMatch = path.match(/^\/api\/admin\/tournaments\/(\d+)$/);
        if (delTMatch && method === 'DELETE') {
          const tId = Number(delTMatch[1]);
          await env.DB.batch([
            env.DB.prepare('DELETE FROM matches WHERE tournament_id = ?').bind(tId),
            env.DB.prepare('DELETE FROM participants WHERE tournament_id = ?').bind(tId),
            env.DB.prepare('DELETE FROM tournaments WHERE id = ?').bind(tId)
          ]);
          return json({ ok: true });
        }

        // Generate next Swiss round
        const roundMatch = path.match(/^\/api\/admin\/tournaments\/(\d+)\/generate-round$/);
        if (roundMatch && method === 'POST') {
          return await handleGenerateSwissRound(env, Number(roundMatch[1]));
        }

        // Update match score
        const scoreMatch = path.match(/^\/api\/admin\/matches\/(\d+)$/);
        if (scoreMatch && method === 'PATCH') {
          return await handleUpdateMatch(request, env, Number(scoreMatch[1]));
        }

        // Auto-generate demo players (and optionally enroll them in a tournament)
        if (path === '/api/admin/demo-players' && method === 'POST') {
          const { count, tournament_id } = await request.json();
          const num = Math.min(Math.max(Number(count) || 8, 1), 64);

          const demoHash = await hashPassword('demo123');
          const batchId = Date.now().toString(36).slice(-4);
          const userStmts = [];

          for (let i = 1; i <= num; i++) {
            const suffix = `${batchId}${i}`;
            const username = `DemoPlayer_${suffix}`;
            const email = `demo_${suffix}@example.com`;
            const cocTag = `#DM${suffix.toUpperCase()}`;
            const townHall = Math.floor(Math.random() * 8) + 12;

            userStmts.push(
              env.DB.prepare(
                'INSERT INTO users (username, email, password_hash, coc_tag, town_hall) VALUES (?, ?, ?, ?, ?)'
              ).bind(username, email, demoHash, cocTag, townHall)
            );
          }

          const insertResults = await env.DB.batch(userStmts);

          let enrolled = 0;
          if (tournament_id) {
            const t = await env.DB.prepare('SELECT status FROM tournaments WHERE id = ?')
              .bind(Number(tournament_id)).first();
            if (t && t.status === 'open') {
              const partStmts = insertResults.map((r) =>
                env.DB.prepare(
                  'INSERT OR IGNORE INTO participants (tournament_id, user_id) VALUES (?, ?)'
                ).bind(Number(tournament_id), r.meta.last_row_id)
              );
              await env.DB.batch(partStmts);
              enrolled = partStmts.length;
            }
          }

          return json({ ok: true, created: num, enrolled }, 201);
        }

        // Delete all demo players and their matches/signups
        if (path === '/api/admin/demo-players' && method === 'DELETE') {
          await env.DB.batch([
            env.DB.prepare("DELETE FROM matches WHERE player1_id IN (SELECT id FROM users WHERE email LIKE 'demo_%@example.com') OR player2_id IN (SELECT id FROM users WHERE email LIKE 'demo_%@example.com')"),
            env.DB.prepare("DELETE FROM participants WHERE user_id IN (SELECT id FROM users WHERE email LIKE 'demo_%@example.com')"),
            env.DB.prepare("DELETE FROM users WHERE email LIKE 'demo_%@example.com'")
          ]);
          return json({ ok: true });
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
  if (user.is_suspended) {
    return json({ error: 'Your account has been suspended.' }, 403);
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
    ORDER BY p.points DESC, p.stars_total DESC, p.destruction_avg DESC,
      CASE WHEN p.time_avg = 0 THEN 9999 ELSE p.time_avg END ASC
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
    ).bind(tournamentId,
