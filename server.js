require("dotenv").config();
const express=require("express"), helmet=require("helmet"), session=require("express-session"), bcrypt=require("bcryptjs"), {Pool}=require("pg");
const app=express(), port=process.env.PORT||3000;
const pool=process.env.DATABASE_URL?new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_URL.includes("localhost")?false:{rejectUnauthorized:false}}):null;
app.set("trust proxy",1); app.use(helmet({contentSecurityPolicy:false})); app.use(express.json({limit:"1mb"}));
app.use(session({name:"mc.sid",secret:process.env.SESSION_SECRET||"CHANGE_ME_BEFORE_PRODUCTION",resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:7*864e5}}));
const ranks=[
{name:"Owner",color:"#facc15",weight:100,description:"Vollzugriff auf das Netzwerk"},
{name:"STV. Owner",color:"#f59e0b",weight:95,description:"Stellvertretende Serverleitung"},
{name:"Admin",color:"#ef4444",weight:90,description:"Administration und Verwaltung"},
{name:"Test-Admin",color:"#fb7185",weight:85,description:"Admin in der Probezeit"},
{name:"Teamleitung",color:"#a78bfa",weight:80,description:"Leitung des Teams"},
{name:"STV. Teamleitung",color:"#8b5cf6",weight:75,description:"Stellvertretende Teamleitung"},
{name:"Moderator",color:"#38bdf8",weight:70,description:"Moderation des Servers"},
{name:"Test-Moderator",color:"#0ea5e9",weight:65,description:"Moderator in der Probezeit"},
{name:"Supporter",color:"#34d399",weight:60,description:"Hilfe und Support"},
{name:"Test-Supporter",color:"#10b981",weight:55,description:"Supporter in der Probezeit"},
{name:"Premium",color:"#e879f9",weight:30,description:"Premium-Mitglied"},
{name:"VIP+",color:"#c084fc",weight:25,description:"VIP Plus"},
{name:"VIP",color:"#a78bfa",weight:20,description:"VIP-Mitglied"},
{name:"Spieler",color:"#94a3b8",weight:10,description:"Standardrang für neue Spieler"}
];
async function initDb(){if(!pool)return;await pool.query(`
CREATE TABLE IF NOT EXISTS mc_users(id BIGSERIAL PRIMARY KEY,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,username TEXT NOT NULL,mc_uuid TEXT UNIQUE,rank_name TEXT NOT NULL DEFAULT 'Spieler',created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS mc_news(id BIGSERIAL PRIMARY KEY,title TEXT NOT NULL,body TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS mc_audit(id BIGSERIAL PRIMARY KEY,actor BIGINT,action TEXT NOT NULL,details JSONB DEFAULT '{}',created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
CREATE TABLE IF NOT EXISTS mc_settings(key TEXT PRIMARY KEY,value JSONB NOT NULL DEFAULT '{}');
`);}
const requireDb=(req,res,next)=>pool?next():res.status(503).json({error:"Datenbank ist noch nicht verbunden. DATABASE_URL in Railway setzen."});
const auth=(req,res,next)=>req.session.user?next():res.status(401).json({error:"Bitte anmelden."});
const owner=(req,res,next)=>req.session.user?.rank_name==="Owner"?next():res.status(403).json({error:"Keine Berechtigung."});
app.get("/api/health",(req,res)=>res.json({ok:true,database:!!pool,service:"Minecraft Control Center"}));
app.get("/api/public",(req,res)=>res.json({name:process.env.SERVER_NAME||"Freiburg Community",ip:process.env.MINECRAFT_SERVER_IP||"play.example.net",discord:process.env.DISCORD_URL||"",ranks,maintenance:false}));
app.get("/api/me",(req,res)=>res.json({user:req.session.user||null}));
app.post("/api/register",requireDb,async(req,res)=>{try{const {email,password,username}=req.body||{};if(!/^\S+@\S+\.\S+$/.test(email||"")||!password||password.length<10||!username||username.length>16)return res.status(400).json({error:"Bitte gültige E-Mail, Minecraft-Name und Passwort (mind. 10 Zeichen) angeben."});const hash=await bcrypt.hash(password,12);const q=await pool.query("INSERT INTO mc_users(email,password_hash,username) VALUES($1,$2,$3) RETURNING id,email,username,rank_name,mc_uuid",[email.toLowerCase(),hash,username]);req.session.user=q.rows[0];res.status(201).json({user:q.rows[0]});}catch(e){res.status(e.code==="23505"?409:500).json({error:e.code==="23505"?"E-Mail oder Minecraft-Konto bereits registriert.":"Registrierung fehlgeschlagen."});}});
app.post("/api/login",requireDb,async(req,res)=>{const {email,password}=req.body||{};const q=await pool.query("SELECT * FROM mc_users WHERE email=$1",[String(email||"").toLowerCase()]);if(!q.rowCount||!await bcrypt.compare(password||"",q.rows[0].password_hash))return res.status(401).json({error:"Anmeldedaten stimmen nicht."});const {id,email:e,username,rank_name,mc_uuid}=q.rows[0];req.session.user={id,email:e,username,rank_name,mc_uuid};res.json({user:req.session.user});});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/news",async(req,res)=>{if(!pool)return res.json([]);const q=await pool.query("SELECT id,title,body,created_at FROM mc_news ORDER BY created_at DESC LIMIT 20");res.json(q.rows);});
app.post("/api/admin/news",requireDb,auth,owner,async(req,res)=>{const {title,body}=req.body||{};if(!title||!body)return res.status(400).json({error:"Titel und Text erforderlich."});const q=await pool.query("INSERT INTO mc_news(title,body) VALUES($1,$2) RETURNING *",[title,body]);await pool.query("INSERT INTO mc_audit(actor,action,details) VALUES($1,'news.create',$2)",[req.session.user.id,JSON.stringify({id:q.rows[0].id})]);res.status(201).json(q.rows[0]);});
app.get("/api/admin/players",requireDb,auth,owner,async(req,res)=>{const q=await pool.query("SELECT id,email,username,rank_name,mc_uuid,created_at FROM mc_users ORDER BY created_at DESC LIMIT 200");res.json(q.rows);});
app.patch("/api/admin/players/:id/rank",requireDb,auth,owner,async(req,res)=>{const rank=ranks.find(x=>x.name===req.body.rank);if(!rank)return res.status(400).json({error:"Unbekannter Rang."});const q=await pool.query("UPDATE mc_users SET rank_name=$1 WHERE id=$2 RETURNING id,email,username,rank_name",[rank.name,req.params.id]);if(!q.rowCount)return res.status(404).json({error:"Spieler nicht gefunden."});await pool.query("INSERT INTO mc_audit(actor,action,details) VALUES($1,'player.rank',$2)",[req.session.user.id,JSON.stringify({target:req.params.id,rank:rank.name})]);res.json(q.rows[0]);});
app.use(express.static("public"));app.get("*",(req,res)=>res.sendFile(require("path").join(__dirname,"public","index.html")));
initDb().then(()=>app.listen(port,"0.0.0.0",()=>console.log("Minecraft Control Center listening on "+port))).catch(e=>{console.error("Database initialization failed:",e.message);process.exit(1);});