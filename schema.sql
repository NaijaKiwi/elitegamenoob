-- Users (Players and Admins)
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  coc_tag TEXT NOT NULL UNIQUE,
  town_hall INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'player', -- 'player' or 'admin'
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Tournaments
CREATE TABLE IF NOT EXISTS tournaments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open', -- 'open', 'active', 'completed'
  current_round INTEGER NOT NULL DEFAULT 0,
  max_swiss_rounds INTEGER NOT NULL DEFAULT 5,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Tournament Participants & Standings
CREATE TABLE IF NOT EXISTS participants (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tournament_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  points INTEGER NOT NULL DEFAULT 0,
  stars_total INTEGER NOT NULL DEFAULT 0,
  destruction_avg REAL NOT NULL DEFAULT 0.0,
  matches_played INTEGER NOT NULL DEFAULT 0,
  had_bye INTEGER NOT NULL DEFAULT 0,
  is_eliminated INTEGER NOT NULL DEFAULT 0,
  UNIQUE(tournament_id, user_id),
  FOREIGN KEY (tournament_id) REFERENCES tournaments(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- Matches & Results
CREATE TABLE IF NOT EXISTS matches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tournament_id INTEGER NOT NULL,
  round_number INTEGER NOT NULL,
  player1_id INTEGER NOT NULL,
  player2_id INTEGER, -- NULL means Player 1 received a Bye
  p1_stars INTEGER DEFAULT 0,
  p1_destruction REAL DEFAULT 0.0,
  p2_stars INTEGER DEFAULT 0,
  p2_destruction REAL DEFAULT 0.0,
  winner_id INTEGER,
  status TEXT NOT NULL DEFAULT 'pending', -- 'pending', 'completed'
  FOREIGN KEY (tournament_id) REFERENCES tournaments(id) ON DELETE CASCADE,
  FOREIGN KEY (player1_id) REFERENCES users(id),
  FOREIGN KEY (player2_id) REFERENCES users(id)
);