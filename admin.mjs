import {db} from './db.mjs';
const nick=process.argv[2];if(!nick){console.error('Usage: npm run admin -- NICK');process.exitCode=1;}else{const r=db.prepare('UPDATE users SET admin=1,banned=0 WHERE nick_key=?').run(nick.normalize('NFKC').toLowerCase());console.log(r.changes?'Administrator enabled. Sign in again.':'User not found. Register first.');if(!r.changes)process.exitCode=1;}db.close();
