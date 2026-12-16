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

      // --- ADMIN ROUTES (Protected) ---
      if (path.startsWith('/api/admin/')) {
        const user = await getAuthUser(request, env);
        if (!user || user.role !== 'admin') {
          return json({ error: 'Forbidden: Admin access required' }, 403);
        }

        if (path === '/api/admin/users' && method === 'GET') {
          const { results } = await env.DB.prepare(
            'SELECT id, username, email, coc_tag, town_hall, role, created_at FROM users ORDER BY created_at DESC'
          ).all();
          return json(results);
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
          return await handleGenerateSwissRound(env, Number
