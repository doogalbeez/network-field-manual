import {createRemoteJWKSet, jwtVerify} from "jose";
import manual from "../Manual/index.html";
import client from "../Manual/assistant-client.txt";
import {handle} from "./routes.js";

let cached;
async function identity(token, env) {
  const issuer=env.TEAM_DOMAIN;
  if(!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(issuer)) throw Error("Invalid team domain");
  if(cached?.issuer!==issuer) cached={
    issuer, keys:createRemoteJWKSet(new URL(issuer+"/cdn-cgi/access/certs"))
  };
  const {payload}=await jwtVerify(token,cached.keys,{
    issuer, audience:env.ACCESS_AUD, algorithms:["RS256"], requiredClaims:["exp","email","sub"]
  });
  return payload;
}
export default {fetch(request,env){
  return handle(request,env,{identity,manual,client,send:fetch});
}};
