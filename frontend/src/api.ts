export let csrf = '';
export function setCsrf(value: string) { csrf = value; }
export async function api(path: string, data?: unknown, method?: string) {
  const response = await fetch('/api' + path, {method: method || (data === undefined ? 'GET' : 'POST'), credentials:'same-origin', headers: {'Content-Type':'application/json', 'X-CSRF-Token':csrf}, body:data === undefined ? undefined : JSON.stringify(data)});
  if (!response.ok) { const error = await response.json().catch(()=>({detail: response.statusText})); throw new Error(typeof error.detail === 'string' ? error.detail : JSON.stringify(error.detail)); }
  return response.json();
}
export function uploadEvidence(form: FormData, progress: (n:number)=>void): Promise<unknown> {
  return new Promise((resolve,reject)=> { const xhr = new XMLHttpRequest(); xhr.open('POST','/api/evidence'); xhr.setRequestHeader('X-CSRF-Token',csrf); xhr.upload.onprogress=e=>{if(e.lengthComputable)progress(Math.round(e.loaded/e.total*100));}; xhr.onload=()=>{let d;try{d=JSON.parse(xhr.responseText);}catch{reject(new Error('Upload failed'));return;}xhr.status<300?resolve(d):reject(new Error(d.detail));};xhr.onerror=()=>reject(new Error('Network error'));xhr.send(form); });
}
