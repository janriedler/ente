import nacl from "tweetnacl"
import {blake2b} from "blakejs"
import {setup,random,b64,decode,digest} from "../src/srp.ts"

interface Env { DB:D1Database; MEDIA:R2Bucket; ACCESS_CODE:string }
type Row = Record<string,any>
const json=(data:unknown,init?:ResponseInit)=>Response.json(data,init)
const fail=(status:number):never=>{throw json({error:status===404?"Not found":"Request rejected"},{status})}
const requireFields=(b:Row,...names:string[])=>{
  if(names.some(k=>typeof b?.[k]!=="string" || !b[k])) fail(400)
}
const wrap=(b:Row)=>{
  requireFields(b,"encryptedKey","keyDecryptionNonce")
  return JSON.stringify({encryptedKey:b.encryptedKey,keyDecryptionNonce:b.keyDecryptionNonce})
}
function seal(token:Uint8Array,key:string){
  const pk=decode(key),pair=nacl.box.keyPair.fromSecretKey(random(32))
  if(pk.length!==32 || !nacl.scalarMult(pair.secretKey,pk).some(Boolean)) return fail(400)
  const nonce=blake2b(new Uint8Array([...pair.publicKey,...pk]),undefined,24)
  return b64(new Uint8Array([...pair.publicKey,...nacl.box(token,nonce,pk,pair.secretKey)]))
}
export const onRequest:PagesFunction<Env>=async ({request,env,waitUntil})=>{
  let r:Response
  try { r=request.method==="OPTIONS"?new Response(null,{status:204}):await handle(request,env) }
  catch(e){r=e instanceof Response?e:json({error:"Internal error"},{status:500})}
  // Temporarily count only known routes and status, without URLs, headers or IDs.
  if(waitUntil && Date.now()<1797373200000 && (request.headers.has("X-Auth-Token") || new URL(request.url).pathname.startsWith("/object/"))){
    const path=new URL(request.url).pathname
    const name=["/collections","/collections/v2","/collections/v3","/collections/v2/diff","/users/pq-key","/users/locker-usage","/users/details/v2","/users/session-validity/v2","/remote-store/feature-flags","/trash/v2/diff","/files","/files/meta","/files/upload-eligibility","/files/upload-url","/files/upload-urls","/files/multipart-upload-url","/files/multipart-upload-urls","/files/data/status-diff","/files/update","/billing/subscription","/remote-store","/user-entity/key","/user-entity/entity/diff","/social/diff","/files/info","/files/size"].includes(path)?path:path.startsWith("/object/")?"/object":"other"
    waitUntil(env.DB.prepare("INSERT INTO sync_status VALUES(?,?,1) ON CONFLICT(route,status) DO UPDATE SET n=n+1").bind(request.method+" "+name,r.status).run().catch(()=>{}))
  }
  const out=new Response(r.body,r)
  out.headers.set("Access-Control-Allow-Origin","*")
  out.headers.set("Access-Control-Allow-Headers",request.headers.get("Access-Control-Request-Headers")||"*")
  out.headers.set("Access-Control-Allow-Methods","GET,HEAD,POST,PUT,DELETE,OPTIONS")
  out.headers.set("Access-Control-Expose-Headers","ETag,Content-Length,Content-Range")
  out.headers.set("Cache-Control","private, no-store")
  out.headers.set("X-Content-Type-Options","nosniff")
  return out
}
async function handle(req:Request,{DB,MEDIA,ACCESS_CODE}:Env):Promise<Response>{
  const {origin,pathname,searchParams:q}=new URL(req.url)
  const p=pathname.replace(/\/$/,""),route=req.method+" "+p,now=Date.now()
  const sql=(s:string,...v:any[])=>v.length?DB.prepare(s).bind(...v):DB.prepare(s)
  const one=(s:string,...v:any[])=>sql(s,...v).first<Row>()
  const rows=async(s:string,...v:any[])=>(await sql(s,...v).all<Row>()).results
  const tick=()=>sql("UPDATE clock SET t=max(t+1,?) WHERE id=1",now*1000)
  const ok=()=>json({})
  if(route==="GET /ping"){
    await one("SELECT t FROM clock")
    return json({message:"pong",id:"photos-edge"})
  }
  if(!ACCESS_CODE) return fail(503)
  if(p.startsWith("/object/")) return objects(req,MEDIA,DB,p.slice(8))
  if(Number(req.headers.get("Content-Length"))>1000000) return fail(413)
  let b:Row={}
  if(req.body && !["GET","HEAD"].includes(req.method) && req.headers.get("content-length")!=="0"){
    try{b=await req.json()}catch{return fail(400)}
    if(!b || typeof b!=="object")return fail(400)
  }
  const email=String(b.email??q.get("email")??"").trim().toLowerCase()
  if(route==="POST /users/ott" || route==="POST /users/verify-email" || route==="GET /users/srp/attributes"){
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>254)return fail(400)
    if(route==="POST /users/ott") return ok()
    if(route==="GET /users/srp/attributes"){
      const u=await one("SELECT attrs,srp FROM users WHERE email=?",email)
      if(!u?.srp)return fail(404)
      const {memLimit,opsLimit,kekSalt}=JSON.parse(u.attrs)
      return json({attributes:{...JSON.parse(u.srp),memLimit,opsLimit,kekSalt,isEmailMFAEnabled:true}})
    }
    const ip=req.headers.get("cf-connecting-ip")||"unknown"
    const limit=await one("INSERT INTO attempts VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN expires<? THEN 1 ELSE n+1 END, expires=CASE WHEN expires<? THEN excluded.expires ELSE expires END RETURNING n",await digest(ip),now+900000,now,now)
    if(!limit || limit.n>12)return fail(429)
    if(typeof b.ott!=="string" || !nacl.verify(decode(await digest(b.ott)),decode(await digest(ACCESS_CODE))))return fail(401)
    // Match Museum generateAuthToken and the Rust client's validate_auth_token.
    // Seal and hash the same prefixed payload for returning and new accounts.
    const raw=new Uint8Array([...new TextEncoder().encode("auth-token"),...random(32)])
    const token=b64(raw).replaceAll("+","-").replaceAll("/","_")
    const key=await digest(token)
    // Read key state and issue the session atomically. Setting keys revokes other bootstrap tokens.
    const batch=await DB.batch<Row>([
      sql("INSERT OR IGNORE INTO users(email) VALUES(?)",email),
      sql("INSERT INTO tokens SELECT ?,id,? FROM users WHERE email=?",key,now+180*86400000,email),
      sql("SELECT id,attrs FROM users WHERE email=?",email),
      sql("DELETE FROM attempts WHERE expires<?",now),sql("DELETE FROM tokens WHERE expires<?",now),sql("DELETE FROM proofs WHERE expires<?",now)
    ])
    const {id,attrs}=batch[2].results[0]
    if(!attrs)return json({id,token})
    const keyAttributes=JSON.parse(attrs)
    return json({id,keyAttributes,encryptedToken:seal(raw,keyAttributes.publicKey)})
  }
  const session=await digest(req.headers.get("X-Auth-Token")||"")
  const user=await one("SELECT users.* FROM users JOIN tokens ON uid=users.id WHERE hash=? AND expires>?",session,now)
  if(!user)return fail(401)
  const uid=user.id,attrs=user.attrs?JSON.parse(user.attrs):undefined
  if(route==="POST /users/logout"){await sql("DELETE FROM tokens WHERE hash=?",session).run();return ok()}
  if(route==="GET /users/session-validity/v2")return json({hasSetKeys:!!attrs,keyAttributes:attrs})
  if(route==="PUT /users/attributes"){
    const a=b.keyAttributes
    requireFields(a,"publicKey","encryptedKey","keyDecryptionNonce","encryptedSecretKey","secretKeyDecryptionNonce","kekSalt")
    if(!(a.memLimit>0 && a.opsLimit>0))return fail(400)
    seal(random(32),a.publicKey)
    const [,set]=await DB.batch([sql("DELETE FROM tokens WHERE uid=? AND hash<>? AND EXISTS(SELECT 1 FROM users WHERE id=? AND attrs IS NULL)",uid,session,uid),
      sql("UPDATE users SET attrs=? WHERE id=? AND attrs IS NULL",JSON.stringify(a),uid)])
    return set.meta.changes?ok():fail(409)
  }
  if(!attrs)return fail(403)
  if(route==="POST /users/srp/setup"){
    if(user.srp)return fail(400)
    requireFields(b,"srpUserID","srpSalt","srpVerifier","srpA")
    const {srpB,proof,answer}=await setup(b.srpA,b.srpVerifier),setupID=crypto.randomUUID()
    await sql("INSERT INTO proofs VALUES(?,?,?,?,?,?)",setupID,await digest(proof),answer,JSON.stringify({srpSalt:b.srpSalt,srpUserID:b.srpUserID}),session,now+300000).run()
    return json({setupID,srpB})
  }
  if(route==="POST /users/srp/complete"){
    requireFields(b,"setupID","srpM1")
    const proof=await one("DELETE FROM proofs WHERE id=? AND session=? AND expires>? RETURNING *",b.setupID,session,now)
    if(!proof||proof.hash!==await digest(b.srpM1))return fail(401)
    if(!(await sql("UPDATE users SET srp=? WHERE id=? AND srp IS NULL",proof.setup,uid).run()).meta.changes)return fail(409)
    return json({setupID:b.setupID,srpM2:proof.answer})
  }
  const client=(req.headers.get("X-Client-Package")??"").toLowerCase()
  const app=client.includes("locker")?"locker":"photos"
  if(route==="GET /users/locker-usage"){
    const usage=await one("SELECT count(*) n,coalesce(sum(bytes),0) bytes FROM photos WHERE uid=? AND json_extract(data,'$.app')='locker'",uid)
    const usedStorage=usage!.bytes,usedFileCount=usage!.n,limit=Number.MAX_SAFE_INTEGER
    return json({isPaid:true,isFamily:false,usedStorage,usedFileCount,userFileCount:usedFileCount,userStorage:usedStorage,fileLimit:limit,remainingFileCount:limit-usedFileCount,storageLimit:limit,remainingStorage:limit-usedStorage})
  }
  const subscription={id:uid,userID:uid,productID:"free",storage:Number.MAX_SAFE_INTEGER,expiryTime:4102444800000000,paymentProvider:"free",attributes:{},price:"0",period:"year",originalTransactionID:""}
  if(route==="GET /billing/subscription")return json({subscription})
  if(route==="GET /users/details/v2"){
    const stats=await one("SELECT coalesce(sum(bytes),0) usage,count(*) fileCount FROM photos WHERE uid=?",uid)
    return json({...stats,email:user.email,subscription,storageBonus:0,referralStorageCap:0,profileData:{canDisableEmailMFA:false,isEmailMFAEnabled:true,isTwoFactorEnabled:false,passkeyCount:0}})
  }
  if(route==="GET /users/public-key" && email===user.email)return json({publicKey:attrs.publicKey})
  if(route==="GET /remote-store/feature-flags")return json({enableMobMultiPart:true,disableCFWorker:true,serverApiFlag:1})
  if(route==="GET /remote-store")return json(await one("SELECT value FROM settings WHERE uid=? AND key=?",uid,q.get("key"))??fail(404))
  if(route==="POST /remote-store/update"){
    requireFields(b,"key","value")
    await sql("INSERT OR REPLACE INTO settings VALUES(?,?,?)",uid,b.key,b.value).run();return ok()
  }
  if(req.method==="DELETE" && p.startsWith("/remote-store/")){
    await sql("DELETE FROM settings WHERE uid=? AND key=?",uid,decodeURIComponent(p.slice(14))).run();return ok()
  }

  const since=Number(q.get("sinceTime")||0)
  if(p.startsWith("/user-entity/")||p.startsWith("/authenticator/")){
    const scope=p.split("/")[1],auth=scope==="authenticator",kind=auth?"totp":b.type??q.get("type")
    const action=req.method+" "+p.slice(scope.length+1)
    if(action!=="DELETE /entity" && (!kind||typeof kind!=="string"))return fail(400)
    if(["GET /key","POST /key","POST /key/ensure"].includes(action)){
      if(req.method==="POST"){
        requireFields(b,"encryptedKey","header")
        const data={userID:uid,type:kind,header:b.header,encryptedKey:b.encryptedKey,createdAt:now*1000}
        const inserted=await sql("INSERT OR IGNORE INTO entity_keys VALUES(?,?,?,?)",uid,scope,kind,JSON.stringify(data)).run()
        if(!inserted.meta.changes && action==="POST /key")return fail(409)
      }
      const row=await one("SELECT data FROM entity_keys WHERE uid=? AND scope=? AND kind=?",uid,scope,kind)
      return row?json(JSON.parse(row.data)):fail(404)
    }
    const entity=(r:Row)=>({id:r.id,userID:uid,type:r.kind,createdAt:r.created,updatedAt:r.updated,isDeleted:r.data===null,...(r.data?JSON.parse(r.data):{encryptedData:null,header:null})})
    if(action==="GET /entity/diff"){
      const limit=Math.min(1000,Math.max(1,Number(q.get("limit")||100)))
      const list=await rows("SELECT * FROM entities WHERE uid=? AND scope=? AND kind=? AND updated>? ORDER BY updated LIMIT ?",uid,scope,kind,since,limit)
      return json({diff:list.map(entity),timestamp:list.at(-1)?.updated??since})
    }
    if(["POST /entity","PUT /entity","DELETE /entity"].includes(action)){
      const del=req.method==="DELETE",create=req.method==="POST"
      if(!del)requireFields(b,"header","encryptedData")
      const data=del?null:JSON.stringify({header:b.header,encryptedData:b.encryptedData})
      const id=del?q.get("id"):b.id??(create?crypto.randomUUID():null)
      if(!id||typeof id!=="string")return fail(400)
      const op=create?sql("INSERT OR IGNORE INTO entities SELECT ?,?,?,?,?,t,t FROM clock RETURNING *",uid,scope,kind,id,data):
        sql("UPDATE entities SET data=?,updated=(SELECT t FROM clock) WHERE uid=? AND scope=? AND id=? AND (? OR kind=?) AND (? IS NULL OR updated=?) RETURNING *",data,uid,scope,id,Number(del),kind??null,b.expectedUpdatedAt??null,b.expectedUpdatedAt??null)
      const [,res]=await DB.batch<Row>([tick(),op])
      return res.results.length?json(entity(res.results[0])):fail(409)
    }
  }
  const album=(r:Row)=>({...JSON.parse(r.data),id:r.id,owner:{id:uid,email:user.email},sharees:[],publicURLs:[],isDeleted:false,updationTime:r.stamp})
  const owned=async(id:number)=>await one("SELECT * FROM albums WHERE uid=? AND id=? AND coalesce(json_extract(data,'$.app'),'photos')=?",uid,id,app)??fail(404)
  if(route==="POST /collections"){
    wrap(b)
    if(!["album","folder","favorites","uncategorized"].includes(b.type))return fail(400)
    const data={app,kekEncryptedKey:b.kekEncryptedKey,kekKeyDecryptionNonce:b.kekKeyDecryptionNonce,name:"",encryptedName:b.encryptedName??"",nameDecryptionNonce:b.nameDecryptionNonce??"",type:b.type,attributes:b.attributes??{},magicMetadata:b.magicMetadata,...JSON.parse(wrap(b))}
    const [,created]=await DB.batch<Row>([tick(),sql("INSERT INTO albums(uid,data,stamp) SELECT ?,?,t FROM clock RETURNING *",uid,JSON.stringify(data))])
    return json({collection:album(created.results[0])})
  }
  if(route==="GET /collections"||route==="GET /collections/v2"||route==="GET /collections/v3"){
    const list=(await rows("SELECT * FROM albums WHERE uid=? AND stamp>? AND coalesce(json_extract(data,'$.app'),'photos')=? ORDER BY stamp"+(route.endsWith("v3")?" LIMIT ?":""),uid,since,app,...(route.endsWith("v3")?[Math.max(1,Math.min(1000,Number(q.get("limit")||1000)))]:[]))).map(album)
    return json(!route.endsWith("v3")?{collections:list}:{owned:list,shared:[]})
  }
  if(/^GET \/collections\/\d+$/.test(route))return json({collection:album(await owned(Number(p.split("/").pop())))})
  if(route==="POST /collections/rename"||route==="PUT /collections/magic-metadata"){
    const rename=route.endsWith("rename")
    const id=rename?b.collectionID:b.id
    await owned(id)
    if(rename)requireFields(b,"encryptedName","nameDecryptionNonce")
    const patch=rename?{encryptedName:b.encryptedName,nameDecryptionNonce:b.nameDecryptionNonce}:{magicMetadata:b.magicMetadata}
    await DB.batch([tick(),sql("UPDATE albums SET data=json_patch(data,?),stamp=(SELECT t FROM clock) WHERE id=? AND uid=?",JSON.stringify(patch),id,uid)])
    return ok()
  }
  if(route==="GET /collections/v2/diff" || route==="GET /collections/file"){
    const cid=Number(q.get("collectionID"))
    await owned(cid)
    const single=route.endsWith("/file")
    const data=await rows("SELECT photos.id,photos.data,m.* FROM membership m JOIN photos ON photos.id=m.fid WHERE photos.uid=? AND cid=? AND "+(single?"fid=?":"stamp>?")+" ORDER BY stamp LIMIT 101",uid,cid,single?Number(q.get("fileID")):since)
    const diff=data.slice(0,100).map(r=>({...JSON.parse(r.data),...JSON.parse(r.wrapped),id:r.id,ownerID:uid,collectionID:cid,collectionOwnerID:uid,updationTime:r.stamp,isDeleted:!!r.removed}))
    return json(single?{file:diff[0]??fail(404)}:{diff,hasMore:data.length>100})
  }
  // No generated video previews or ML results are stored on this backend.
  if(route==="POST /files/data/status-diff")return json({diff:[]})
  if(route==="GET /files/upload-eligibility")return ok()
  if(["GET /files/upload-urls","POST /files/upload-url","GET /files/multipart-upload-urls","POST /files/multipart-upload-url"].includes(route)){
    const multi=p.includes("multipart"),batch=req.method==="GET"
    const count=batch?Number(q.get("count")||1):1
    if(!Number.isInteger(count)||count<1||count>50)return fail(400)
    const len=Number(b.contentLength??q.get("contentLength")??0)
    if(!Number.isSafeInteger(len)||len<0||(!multi&&len>100000000))return fail(413)
    await sql("DELETE FROM tickets WHERE expires<?",now).run()
    const urls=[]
    for(let i=0;i<count;i++){
      const objectKey=uid+"/"+crypto.randomUUID(),cap=crypto.randomUUID(),url=origin+"/object/"+cap
      let info=null
      if(multi){
        const part=Number(b.partLength??q.get("partLength")),n=Math.ceil(len/part)
        if(!Number.isSafeInteger(part)||part<5242880||part>100000000||!n||n>10000)return fail(400)
        const upload=await MEDIA.createMultipartUpload(objectKey)
        info=JSON.stringify({id:upload.uploadId,part,n,checks:b.partMd5s})
        urls.push({objectKey,partURLs:Array.from({length:n},(_,j)=>url+"?part="+(j+1)),completeURL:url})
      }else urls.push({objectKey,url})
      await sql("INSERT INTO tickets VALUES(?,?,?,?,?,?)",cap,uid,now+7200000,len,b.contentMD5??null,info?JSON.stringify({objectKey,info}):JSON.stringify({objectKey})).run()
    }
    return json(batch?{urls}:urls[0])
  }
  if(route==="POST /files"){
    if(b.id)return fail(501)
    const cid=b.collectionID
    await owned(cid)
    const wrapped=wrap(b),original=b.file?.objectKey,thumb=b.thumbnail?.objectKey
    requireFields(b.file,"objectKey","decryptionHeader")
    requireFields(b.thumbnail,"objectKey","decryptionHeader")
    requireFields(b.metadata,"encryptedData","decryptionHeader")
    if(!original.startsWith(uid+"/")||!thumb.startsWith(uid+"/")||original===thumb)return fail(403)
    const [f,t]=await Promise.all([MEDIA.head(original),MEDIA.head(thumb)])
    if(!f||!t)return fail(400)
    const data={app,file:{...b.file,size:f.size},thumbnail:{...b.thumbnail,size:t.size},metadata:b.metadata,magicMetadata:b.magicMetadata,pubMagicMetadata:b.pubMagicMetadata,info:{fileSize:f.size,thumbSize:t.size}}
    const [,created]=await DB.batch<Row>([tick(),
      sql("INSERT INTO photos(uid,data,original,thumb,bytes) VALUES(?,?,?,?,?) RETURNING id,(SELECT t FROM clock) stamp",uid,JSON.stringify(data),original,thumb,f.size+t.size),
      sql("INSERT INTO membership(cid,fid,wrapped,stamp) SELECT ?,(SELECT id FROM photos WHERE original=? AND uid=?),?,t FROM clock",cid,original,uid,wrapped),
      sql("UPDATE albums SET stamp=(SELECT t FROM clock) WHERE id=?",cid)])
    const {id,stamp}=created.results[0]
    return json({...data,...JSON.parse(wrapped),id,ownerID:uid,collectionID:cid,collectionOwnerID:uid,isDeleted:false,updationTime:stamp})
  }
  if(route==="POST /collections/restore-files" || route==="POST /collections/add-files" || route==="POST /collections/move-files"){
    const move=p.endsWith("move-files"),cid=move?b.toCollectionID:b.collectionID
    await owned(cid)
    if(move){await owned(b.fromCollectionID);if(cid===b.fromCollectionID)return fail(400)}
    if(!Array.isArray(b.files)||!b.files.length||b.files.length>250)return fail(400)
    const ids=b.files.map((x:Row)=>x.id)
    const count=await one("SELECT count(*) n FROM photos WHERE uid=? AND coalesce(json_extract(data,'$.app'),'photos')=? AND id IN (SELECT value FROM json_each(?))",uid,app,JSON.stringify(ids))
    if(count?.n!==ids.length)return fail(403)
    const ops=[]
    for(const x of b.files){
      ops.push(tick(),sql("INSERT OR REPLACE INTO membership SELECT ?,?,?,t,0 FROM clock",cid,x.id,wrap(x)))
      if(p.endsWith("/restore-files"))ops.push(sql("UPDATE recycle SET restored=1,updated=(SELECT t FROM clock) WHERE uid=? AND fid=?",uid,x.id))
      if(move)ops.push(sql("UPDATE membership SET removed=1,stamp=(SELECT t FROM clock) WHERE cid=? AND fid=?",b.fromCollectionID,x.id))
    }
    ops.push(sql("UPDATE albums SET stamp=(SELECT t FROM clock) WHERE id=?",cid))
    if(move)ops.push(tick(),sql("UPDATE albums SET stamp=(SELECT t FROM clock) WHERE id=?",b.fromCollectionID))
    await DB.batch(ops)
    return ok()
  }
  if(route==="POST /files/trash"){
    if(!Array.isArray(b.items)||!b.items.length||b.items.length>250)return fail(400)
    const ops=[]
    for(const {fileID,collectionID} of b.items){
      ops.push(tick(),
        sql("INSERT OR REPLACE INTO recycle SELECT ?,fid,cid,t,t,0 FROM membership JOIN photos ON fid=photos.id CROSS JOIN clock WHERE uid=? AND fid=? AND cid=? AND removed=0",uid,uid,fileID,collectionID),
        sql("UPDATE albums SET stamp=(SELECT t FROM clock) WHERE uid=? AND id IN (SELECT cid FROM membership WHERE fid=?) AND EXISTS(SELECT 1 FROM recycle WHERE uid=? AND fid=? AND restored=0)",uid,fileID,uid,fileID),
        sql("UPDATE membership SET stamp=(SELECT t FROM clock),removed=1 WHERE fid=? AND EXISTS(SELECT 1 FROM recycle WHERE uid=? AND fid=? AND restored=0)",fileID,uid,fileID))
    }
    await DB.batch(ops)
    return ok()
  }
  if(route==="GET /trash/v2/diff"){
    const list=await rows("SELECT r.*,p.data,m.wrapped FROM recycle r JOIN photos p ON r.fid=p.id JOIN membership m ON r.fid=m.fid AND r.cid=m.cid WHERE r.uid=? AND r.updated>? AND coalesce(json_extract(p.data,'$.app'),'photos')=? ORDER BY r.updated LIMIT 101",uid,since,app)
    return json({hasMore:list.length>100,diff:list.slice(0,100).map(r=>({
      file:{...JSON.parse(r.data),...JSON.parse(r.wrapped),id:r.fid,ownerID:uid,collectionID:r.cid,collectionOwnerID:uid,isDeleted:false,updationTime:r.updated},
      isDeleted:false,isRestored:!!r.restored,createdAt:r.created,updatedAt:r.updated,deleteBy:4102444800000000
    }))})
  }

  const match=route.match(/^GET \/files\/(download|preview|thumbnail)\/(v[23]\/)?(\d+)$/)
  if(match){
    const row=await one("SELECT original,thumb FROM photos WHERE uid=? AND id=?",uid,Number(match[3]))
    if(!row)return fail(404)
    const cap=crypto.randomUUID(),url=origin+"/object/"+cap
    await sql("INSERT INTO tickets VALUES(?,?,?,0,NULL,?)",cap,uid,now+900000,JSON.stringify({read:match[1]==="download"?row.original:row.thumb})).run()
    return match[2]?json({url}):Response.redirect(url,307)
  }
  return fail(404)
}
async function objects(req:Request,bucket:R2Bucket,db:D1Database,key:string){
  const stmt=db.prepare("SELECT * FROM tickets WHERE key=? AND expires>?").bind(key,Date.now())
  const ticket=await stmt.first<Row>()
  if(!ticket)return fail(404)
  const {read,objectKey,info}=JSON.parse(ticket.multi)
  if(read && req.method==="GET"){
    const obj=await bucket.get(read,{range:req.headers})
    if(!obj)return fail(404)
    const h=new Headers({"Content-Type":"application/octet-stream","Content-Disposition":"attachment","ETag":obj.httpEtag,"Accept-Ranges":"bytes"})
    const range=obj.range as {offset:number,length:number}|undefined
    if(range && req.headers.has("Range")){
      h.set("Content-Range","bytes "+range.offset+"-"+(range.offset+range.length-1)+"/"+obj.size)
      h.set("Content-Length",String(range.length))
      return new Response(obj.body,{status:206,headers:h})
    }
    h.set("Content-Length",String(obj.size))
    return new Response(obj.body,{headers:h})
  }
  if(read||!req.body)return fail(405)
  const size=Number(req.headers.get("content-length"))
  if(!Number.isSafeInteger(size)||size<=0)return fail(400)
  const done=()=>db.prepare("DELETE FROM tickets WHERE key=?").bind(key).run()
  if(info){
    const {id,part,n,checks}=JSON.parse(info)
    const upload=bucket.resumeMultipartUpload(objectKey,id)
    if(req.method==="PUT"){
      const i=Number(new URL(req.url).searchParams.get("part"))
      if(!Number.isInteger(i)||i<1||i>n||size!==(i===n?ticket.bytes-part*(n-1):part))return fail(400)
      const result=await upload.uploadPart(i,req.body,checks?.[i-1]?{md5:decode(checks[i-1]).buffer}:undefined)
      return new Response(null,{headers:{ETag:'"'+result.etag+'"'}})
    }
    if(req.method!=="POST"||size>2000000)return fail(400)
    const xml=await req.text()
    const parts=Array.from(xml.matchAll(/<Part>([\s\S]*?)<\/Part>/g),m=>({partNumber:Number(m[1].match(/<PartNumber>(\d+)<\/PartNumber>/)?.[1]),etag:(m[1].match(/<ETag>(.*?)<\/ETag>/)?.[1]??"").replace(/"|&quot;/g,"")}))
    if(parts.length!==n||parts.some((x,i)=>x.partNumber!==i+1||!x.etag))return fail(400)
    const obj=await upload.complete(parts)
    await done()
    return new Response("<CompleteMultipartUploadResult><ETag>"+obj.httpEtag+"</ETag></CompleteMultipartUploadResult>",{headers:{"Content-Type":"application/xml",ETag:obj.httpEtag}})
  }
  if(req.method!=="PUT"||!size||size>100000000||(ticket.bytes&&size!==ticket.bytes))return fail(400)
  const md5=ticket.md5||req.headers.get("content-md5")
  // R2 conditional create prevents replacement. Keep the ticket valid for network retries on failure.
  const obj=await bucket.put(objectKey,req.body,{onlyIf:{etagDoesNotMatch:"*"},...(md5?{md5:decode(md5).buffer}:{})})
  if(!obj)return fail(409)
  await done()
  return new Response(null,{headers:{ETag:obj.httpEtag}})
}
