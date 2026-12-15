export const onRequest: PagesFunction<{DB:D1Database}> = async ({request,env})=>{
 if(new URL(request.url).pathname!=="/ping") return new Response(null,{status:404})
 await env.DB.prepare("SELECT id FROM users LIMIT 1").first()
 return Response.json({message:"pong",id:"multi-user"})
}