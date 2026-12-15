// Ente's 4096-bit group and padded transcript, see rust/crates/accounts/src/auth/srp.rs
export const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes))
export function decode(s:string) {
  try { return Uint8Array.from(atob(s),c=>c.charCodeAt(0)) } catch { throw new Response(null,{status:400}) }
}
export const random = (n:number) => crypto.getRandomValues(new Uint8Array(n))
export const hash = async (...parts:Uint8Array[]) => new Uint8Array(await crypto.subtle.digest('SHA-256',new Uint8Array(parts.flatMap(p=>Array.from(p)))))
export const digest = async (s:string) => b64(await hash(new TextEncoder().encode(s)))
const N = BigInt("0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF")
const integer = (b:Uint8Array) => b.reduce((x,v)=>x*256n+BigInt(v),0n)
function pad(x:bigint){
  const a=new Uint8Array(512)
  for(let i=511;i>=0;i--){a[i]=Number(x&255n);x>>=8n}
  return a
}
function pow(x:bigint,y:bigint) {
  let z=1n
  while(y){if(y&1n)z=z*x%N;x=x*x%N;y>>=1n}
  return z
}
// Used only to confirm setup after email authorization. Never authorize a login with this proof.
export async function setup(a:string,v:string){
  if(!a || !v || a.length>684 || v.length>684) throw new Response(null,{status:400})
  const A=integer(decode(a)), V=integer(decode(v))
  if(A<=1n || A>=N-1n || V<=1n || V>=N-1n) throw new Response(null,{status:400})
  const k=integer(await hash(pad(N),pad(5n))), b=integer(random(32))
  const B=pad((k*V+pow(5n,b))%N), u=integer(await hash(pad(A),B))
  const S=pad(pow(A*pow(V,u)%N,b))
  const M=await hash(pad(A),B,S)
  return {srpB:b64(B),proof:b64(M),answer:b64(await hash(pad(A),M,await hash(S)))}
}
