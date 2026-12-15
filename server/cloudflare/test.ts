import {DatabaseSync} from "node:sqlite"
import {readFileSync} from "node:fs"
import {createHash} from "node:crypto"
import assert from "node:assert/strict"
import nacl from "tweetnacl"
import {blake2b} from "blakejs"
import {onRequest} from "./functions/[[path]].ts"
const db=new DatabaseSync(":memory:")
db.exec(readFileSync("schema.sql","utf8"))
function prepare(s:string,...args:any[]){
  const st=db.prepare(s)
  const run=()=>({results:st.all(...args),meta:db.prepare("SELECT changes() changes").get()})
  return {bind:(...v:any[])=>prepare(s,...v),first:()=>st.get(...args),run,all:run}
}
const objects=new Map()
const env={ACCESS_CODE:crypto.randomUUID(),DB:{prepare,batch:(ops:any[])=>ops.map(op=>op.run())},
  MEDIA:{head:(key:string)=>objects.get(key),get:(key:string)=>objects.get(key),put:async(key:string,body:any,options:any)=>{
    const bytes=await new Response(body).arrayBuffer()
    if(options?.md5)assert.deepEqual(Buffer.from(options.md5),createHash("md5").update(Buffer.from(bytes)).digest())
    const obj={body:bytes,httpEtag:'"test"',size:bytes.byteLength}
    objects.set(key,obj);return obj
  }}}
async function call(method:string,path:string,token="",data?:any,status=200,client="io.ente.photos"){
  const body=typeof data==="string"?data:JSON.stringify(data)
  const request=new Request(new URL(path,"https://example.test"),{method,body,headers:{"X-Client-Package":client,"X-Auth-Token":token,...(body?{"Content-Length":String(body.length)}:{})}})
  const r=await onRequest({request,env} as any) as Response
  assert.equal(r.status,status,method+" "+path+" returned "+r.status)
  return r.headers.get("Content-Type")?.includes("json")?r.json():r.text()
}
const login=(email:string)=>call("POST","/users/verify-email","",{email,ott:env.ACCESS_CODE})
const owner="alice@example.test"
await call("POST","/users/verify-email","",{email:owner,ott:"invalid"},401)
// Keep in sync with server/pkg/controller/user/auth_payload_test.go.
function checkLoginToken(token:string){
  assert.match(token,/^[A-Za-z0-9_-]{56}$/)
  const payload=Buffer.from(token,"base64url")
  assert.equal(payload.length,42)
  assert.equal(payload.subarray(0,10).toString(),"auth-token")
}
const first=await login(owner)
checkLoginToken(first.token)
const a=await login(owner),b=await login("bob@example.test")
const keys=nacl.box.keyPair()
const attr={publicKey:Buffer.from(keys.publicKey).toString("base64"),encryptedKey:"x",keyDecryptionNonce:"y",encryptedSecretKey:"z",secretKeyDecryptionNonce:"h",kekSalt:"s",memLimit:1,opsLimit:1}
for(const u of [a,b])await call("PUT","/users/attributes",u.token,{keyAttributes:attr})
await call("GET","/users/session-validity/v2",first.token,undefined,401)
const again=await login(owner)
assert(!again.token)
const seal=Buffer.from(again.encryptedToken,"base64"),epk=seal.subarray(0,32)
const nonce=blake2b(Buffer.concat([epk,keys.publicKey]),undefined,24)
const raw=nacl.box.open(seal.subarray(32),nonce,epk,keys.secretKey)
assert(raw)
const session=Buffer.from(raw).toString("base64").replaceAll("+","-").replaceAll("/","_")
checkLoginToken(session)
assert.notEqual(session,a.token)
assert((await call("GET","/users/session-validity/v2",session)).hasSetKeys)
assert((await call("GET","/users/session-validity/v2",a.token)).hasSetKeys)
console.log("Passed: Ente token prefix and size, sealed re-login, parallel sessions")
const wrap={encryptedKey:"key",keyDecryptionNonce:"nonce"}
const {collection}=await call("POST","/collections",a.token,{...wrap,type:"album"})
const cid=collection.id
await call("GET","/collections/"+cid,b.token,undefined,404)
const {urls}=await call("GET","/files/upload-urls?count=2",a.token)
for(const ticket of urls){
  await call("PUT",ticket.url,"","ciphertext")
  await call("PUT",ticket.url,"","replacement",404)
}
const part=(i:number)=>({objectKey:urls[i].objectKey,decryptionHeader:"header"})
const photo=await call("POST","/files",a.token,{...wrap,collectionID:cid,file:part(0),thumbnail:part(1),metadata:{encryptedData:"data",decryptionHeader:"h"}})
const diff="/collections/v2/diff?collectionID="+cid
assert.equal((await call("GET",diff,session)).diff[0].id,photo.id)
assert.equal((await call("GET",diff+"&sinceTime="+photo.updationTime,session)).diff.length,0)
const path="/files/download/v3/"+photo.id
await call("GET",path,b.token,undefined,404)
assert.equal(await call("GET",(await call("GET",path,session)).url),"ciphertext")
await call("POST","/users/logout",session)
await call("GET",path,session,undefined,401)
console.log("Passed: bootstrap revocation, sealed session, isolation, upload, download, cursor, logout")

assert.equal((await call("GET","/users/details/v2",a.token)).subscription.storage,Number.MAX_SAFE_INTEGER)
const body={type:"location",encryptedData:"payload",header:"h"}
const item=await call("POST","/user-entity/entity",a.token,body)
assert(item.id)
assert.equal((await call("GET","/user-entity/entity/diff?type=location",b.token)).diff.length,0)
await call("POST","/files/trash",a.token,{items:[{fileID:photo.id,collectionID:cid}]})
assert.equal((await call("GET","/trash/v2/diff",a.token)).diff[0].file.id,photo.id)
assert((await call("GET",diff,a.token)).diff[0].isDeleted)
await call("POST","/collections/restore-files",a.token,{collectionID:cid,files:[{...wrap,id:photo.id}]})
assert(!(await call("GET",diff,a.token)).diff[0].isDeleted)
console.log("Passed: no app quota, entity isolation, trash and restore")

const locker=(method:string,path:string,data?:any)=>call(method,path,a.token,data,200,"io.ente.locker")
assert.equal((await locker("GET","/users/locker-usage")).usedFileCount,0)
assert.deepEqual((await locker("GET","/collections/v2?sinceTime=0")).collections,[])
for(const type of ["uncategorized","favorites","folder"]){
  const payload={...wrap,kekEncryptedKey:"box",kekKeyDecryptionNonce:"nonce",encryptedName:"cipher",nameDecryptionNonce:"nameNonce",type,attributes:{version:0}}
  const {collection:c}=await locker("POST","/collections",payload)
  assert.equal(c.kekEncryptedKey,payload.kekEncryptedKey)
  assert.deepEqual(await locker("GET","/collections/v2/diff?collectionID="+c.id+"&sinceTime=0"),{diff:[],hasMore:false})
}
assert.equal((await locker("GET","/collections/v2?sinceTime=0")).collections.length,3)
assert.equal((await call("GET","/collections/v2",a.token)).collections.length,1)
console.log("Passed: Locker bootstrap, usage, app separation and three default collections")

assert.deepEqual(await call("POST","/files/data/status-diff",a.token,{lastUpdatedAt:0}),{diff:[]})
await call("GET","/files/upload-eligibility",a.token)
const folder=(await call("POST","/collections",a.token,{...wrap,type:"folder",attributes:{version:1,encryptedPath:"box",pathDecryptionNonce:"nonce"}})).collection
async function mobileUpload(payload:string){
  const contentMD5=createHash("md5").update(payload).digest("base64")
  const ticket=await call("POST","/files/upload-url",a.token,{contentLength:payload.length,contentMD5})
  await call("PUT",ticket.url,"",payload+"x",400)
  await call("PUT",ticket.url,"",payload)
  return {objectKey:ticket.objectKey,decryptionHeader:"header",size:payload.length}
}
const original=await mobileUpload("encrypted-photo"),thumbnail=await mobileUpload("encrypted-preview")
const created=await call("POST","/files",a.token,{...wrap,collectionID:folder.id,file:original,thumbnail,metadata:{encryptedData:"box",decryptionHeader:"header"}})
const pulled=await call("GET","/collections/v2/diff?collectionID="+folder.id+"&sinceTime=0",a.token)
assert.equal(pulled.diff[0].id,created.id)
assert.equal(pulled.diff[0].info.fileSize,original.size)
console.log("Passed: Photos status diff, eligibility, checksum URLs, original and thumbnail upload, file creation and sync")

const flags=await call("GET","/remote-store/feature-flags",a.token)
assert.equal(flags.enableMobMultiPart,true)
assert.equal(flags.serverApiFlag&1,1)
const parts:any[]=[]
Object.assign(env.MEDIA,{
  createMultipartUpload:async()=>({uploadId:"test"}),
  resumeMultipartUpload:()=>({
    uploadPart:async(i:number,body:any)=>{
      const etag=createHash("md5").update(Buffer.from(await new Response(body).arrayBuffer())).digest("hex")
      parts.push({partNumber:i,etag})
      return {etag}
    },
    complete:async(sent:any[])=>{assert.deepEqual(sent,parts);return {httpEtag:'"combined"'}}
  })
})
const partLength=20*1024*1024
const multi=await call("POST","/files/multipart-upload-url",a.token,{contentLength:partLength+1,partLength})
assert.equal(multi.partURLs.length,2)
await call("PUT",multi.partURLs[0],"","x".repeat(partLength))
await call("PUT",multi.partURLs[1],"","y")
const xml=parts.map(x=>"<Part><PartNumber>"+x.partNumber+"</PartNumber><ETag>"+x.etag+"</ETag></Part>").join("")
await call("POST",multi.completeURL,"","<CompleteMultipartUpload>"+xml+"</CompleteMultipartUpload>")
console.log("Passed: direct multipart upload with 20 MiB iOS chunks and completion XML")
