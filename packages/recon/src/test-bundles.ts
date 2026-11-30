/** Test helpers: JWTs and bundles shaped like Vite 8 output. Keys are built at runtime. */
export function jwt(payload: Record<string, unknown>): string {
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${enc({ alg: "HS256", typ: "JWT" })}.${enc(payload)}.${"s".repeat(43)}`;
}

export const ANON = jwt({ iss: "supabase-demo", role: "anon", exp: 1983812996 });
export const SERVICE = jwt({ iss: "supabase-demo", role: "service_role", exp: 1983812996 });
export const LOCAL_API = "http://127.0.0.1:56321";

export const INDEX_HTML = `<!doctype html><html><head>
<script type="module" crossorigin src="/assets/index-AbC123.js"></script>
<link rel="modulepreload" crossorigin href="/assets/vendor-Xyz789.js">
<script src="https://cdn.third-party.example.test/analytics.js"></script>
<script>window.__CONFIG__={env:"prod"}</script>
</head><body><div id="app"></div></body></html>`;

export const INDEX_JS = [
  `import{a as e}from"./vendor-Xyz789.js";`,
  `var Q=fa(\`${LOCAL_API}\`,\`${ANON}\`);`,
  `async function t(){let{data:e}=await Q.from(\`tasks\`).select(\`id, title\`);return e}`,
  `async function p(){return Q.from("profiles").select("email").single()}`,
  `function u(f){return Q.storage.from(\`attachments\`).upload(f.name,f)}`,
  `function g(i){return Q.rpc(\`set_pro\`,{target:i})}`,
  `const b=Array.from(\`abc\`),c=Buffer.from(\`xyz\`);`,
  `n.addEventListener("click",()=>{import(\`./admin-Def456.js\`).then(e=>e.countAllUsers())});`,
  `//# sourceMappingURL=index-AbC123.js.map`,
].join("\n");

export const VENDOR_JS = `export const a=1;/* supabase-js */`;
export const ADMIN_JS = `var s=\`${SERVICE}\`;function c(){return fa(\`${LOCAL_API}\`,s)}export{c as countAllUsers};`;
