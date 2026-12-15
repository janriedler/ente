export const onRequest: PagesFunction<{DB:D1Database}> = async ({request,env})=>{
 if(new URL(request.url).pathname!=="/ping") return new Response(null,{status:404})
 await env.DB.prepare("SELECT t FROM clock").first()
 return Response.json({message:"pong",id:"bootstrap"})
}