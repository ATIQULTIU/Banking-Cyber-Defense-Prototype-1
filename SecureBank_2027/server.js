require("dotenv").config();
const express=require("express"), session=require("express-session");
const SQLiteStore=require("connect-sqlite3")(session), Database=require("better-sqlite3");
const bcrypt=require("bcryptjs"), helmet=require("helmet"), rateLimit=require("express-rate-limit");
const crypto=require("crypto"), path=require("path"), fs=require("fs");
const app=express(), PORT=Number(process.env.PORT||3000), now=()=>new Date().toISOString();
const data=path.join(__dirname,"data"); fs.mkdirSync(data,{recursive:true});
if(!process.env.SESSION_SECRET||process.env.SESSION_SECRET.length<32) throw Error("Set SESSION_SECRET (32+ chars) in .env");
if(!process.env.ADMIN_PASSWORD||process.env.ADMIN_PASSWORD.length<14) throw Error("Set ADMIN_PASSWORD (14+ chars) in .env");
const db=new Database(path.join(data,"securebank.db")); db.pragma("journal_mode=WAL");
db.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,password_hash TEXT,created_at TEXT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,severity TEXT,category TEXT,source TEXT,detail TEXT,status TEXT DEFAULT 'open',created_at TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,actor TEXT,action TEXT,detail TEXT,created_at TEXT);`);
const audit=db.prepare("INSERT INTO audit(actor,action,detail,created_at) VALUES(?,?,?,?)");
const add=db.prepare("INSERT INTO events(severity,category,source,detail,created_at) VALUES(?,?,?,?,?)");
const username=process.env.ADMIN_USERNAME||"admin";
if(!db.prepare("SELECT id FROM users WHERE username=?").get(username)){
 db.prepare("INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)").run(username,bcrypt.hashSync(process.env.ADMIN_PASSWORD,12),now());
 audit.run("system","admin_created","Administrator provisioned from environment",now());
}
if(!db.prepare("SELECT id FROM events LIMIT 1").get()){
 [["critical","Credential abuse","198.51.100.24","Repeated failed sign-ins (simulation)"],
 ["high","API anomaly","203.0.113.17","Unusual demo API request volume (simulation)"],
 ["medium","Configuration","192.0.2.41","TLS configuration review reminder (simulation)"],
 ["low","Access","192.0.2.88","Normal admin session (simulation)"]].forEach(x=>add.run(...x,now()));
}
app.disable("x-powered-by");
app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"],scriptSrc:["'self'"],styleSrc:["'self'"],imgSrc:["'self'","data:"],objectSrc:["'none'"],baseUri:["'self'"],frameAncestors:["'none'"]}}}));
app.use(express.json({limit:"20kb"}));
app.use(session({name:"securebank.sid",secret:process.env.SESSION_SECRET,resave:false,saveUninitialized:false,
 store:new SQLiteStore({db:"sessions.sqlite",dir:data}),cookie:{httpOnly:true,sameSite:"strict",secure:process.env.COOKIE_SECURE==="true",maxAge:1800000}}));
const FAIL=3, WINDOW=900000;
function recentFails(ip){return db.prepare("SELECT COUNT(*) n FROM audit WHERE action='login_failed' AND detail=? AND created_at>?").get(ip,new Date(Date.now()-WINDOW).toISOString()).n;}
function failed(ip,user){audit.run(user||"unknown","login_failed",ip,now());if(recentFails(ip)===FAIL)add.run("high","Suspicious login",ip,`${FAIL} failed sign-ins within 15 minutes (live, this server)`,now());}
function reputation(ip){const v=ip.replace("::ffff:","");if(v==="::1"||v.startsWith("127."))return "Loopback";if(/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(v))return "Private network";if(/^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/.test(v))return "Documentation range (demo)";return "Unverified public";}
const WEIGHT={critical:25,high:12,medium:5,low:1};
const loginLimit=rateLimit({windowMs:900000,limit:8,standardHeaders:"draft-7",legacyHeaders:false});
const apiLimit=rateLimit({windowMs:60000,limit:120,standardHeaders:"draft-7",legacyHeaders:false});
const auth=(req,res,next)=>req.session.user?next():res.status(401).json({error:"Authentication required"});
app.use("/api",apiLimit,(req,res,next)=>{if(["POST","PATCH","DELETE"].includes(req.method)){const o=req.get("origin");if(o&&o!==`${req.protocol}://${req.get("host")}`)return res.status(403).json({error:"Origin rejected"});}next();});
app.use(express.static(path.join(__dirname,"public")));
app.get("/api/health",(req,res)=>res.json({status:"ok",mode:"simulation-only",time:now()}));
app.get("/api/session",(req,res)=>res.json({authenticated:!!req.session.user,username:req.session.user?.username||null}));
app.post("/api/login",loginLimit,async(req,res)=>{
 const {username,password}=req.body||{}; if(typeof username!=="string"||typeof password!=="string")return res.status(400).json({error:"Invalid credentials"});
 const u=db.prepare("SELECT * FROM users WHERE username=?").get(username);
 if(!u||!(await bcrypt.compare(password,u.password_hash))){failed(req.ip,username.slice(0,40));return res.status(401).json({error:"Invalid username or password"});}
 req.session.regenerate(err=>{if(err)return res.status(500).json({error:"Session error"});req.session.user={id:u.id,username:u.username};req.session.since=now();req.session.ip=req.ip;audit.run(u.username,"login_success","Administrator signed in",now());res.json({ok:true});});
});
app.post("/api/logout",auth,(req,res)=>{audit.run(req.session.user.username,"logout","Administrator signed out",now());req.session.destroy(()=>res.clearCookie("securebank.sid").json({ok:true}));});
app.get("/api/overview",auth,(req,res)=>{
 const open=db.prepare("SELECT severity,COUNT(*) count FROM events WHERE status!='resolved' GROUP BY severity").all();
 const risk=Math.min(100,open.reduce((t,x)=>t+(WEIGHT[x.severity]||0)*x.count,0));
 const ips=db.prepare("SELECT source ip,COUNT(*) events,SUM(status!='resolved') open FROM events GROUP BY source ORDER BY events DESC LIMIT 10").all();
 res.json({counts:open,risk,score:100-risk,
  events:db.prepare("SELECT * FROM events ORDER BY id DESC LIMIT 30").all(),
  logs:db.prepare("SELECT * FROM audit ORDER BY id DESC LIMIT 15").all(),
  ips:ips.map(x=>({...x,reputation:reputation(x.ip)})),
  session:{since:req.session.since,ip:req.ip,expires:req.session.cookie.expires,failed:recentFails(req.ip)},
  health:{uptime:Math.round(process.uptime()),memoryMB:Math.round(process.memoryUsage().rss/1048576),database:db.open?"Connected":"Down",node:process.version}});
});
app.post("/api/events/simulate",auth,(req,res)=>{
 const samples=[["critical","Credential abuse","198.51.100.77","Password spraying pattern flagged (simulation)"],["high","Traffic anomaly","203.0.113.92","Burst traffic exceeds demo threshold"],["medium","Endpoint alert","192.0.2.121","Unexpected admin endpoint pattern"],["low","Policy","192.0.2.33","Security policy check completed"]];
 const e=samples[crypto.randomInt(samples.length)],r=add.run(...e,now());audit.run(req.session.user.username,"simulation_created",`Synthetic event #${r.lastInsertRowid}`,now());res.json({ok:true});
});
app.patch("/api/events/:id/resolve",auth,(req,res)=>{const r=db.prepare("UPDATE events SET status='resolved' WHERE id=? AND status!='resolved'").run(Number(req.params.id));if(!r.changes)return res.status(404).json({error:"Open event not found"});audit.run(req.session.user.username,"event_resolved",`Resolved event #${req.params.id}`,now());res.json({ok:true});});
app.patch("/api/events/:id/investigate",auth,(req,res)=>{const r=db.prepare("UPDATE events SET status='investigating' WHERE id=? AND status='open'").run(Number(req.params.id));if(!r.changes)return res.status(404).json({error:"Open event not found"});audit.run(req.session.user.username,"event_investigating",`Event #${req.params.id}`,now());res.json({ok:true});});
app.use((err,req,res,next)=>{console.error(err.message);res.status(500).json({error:"Internal server error"});});
app.listen(PORT,()=>console.log(`SecureBank 2027 running at http://localhost:${PORT}`));