import {readdir, realpath, lstat, open} from 'node:fs/promises';
import {resolve, relative, isAbsolute, sep, extname} from 'node:path';
import {fileURLToPath} from 'node:url';

const defaultRoot = fileURLToPath(new URL('../../Case_mau/', import.meta.url));
const supported = new Set(['.txt', '.md', '.log', '.json', '.csv']);

export async function localCases({operation, path, query, offset = 0, limit = 20}, root = defaultRoot) {
  const base = await realpath(root);
  if (operation === 'list') {
    const files = [];
    async function walk(dir) {
      const entries = await readdir(dir, {withFileTypes:true});
      for (const entry of entries) {
        const full = resolve(dir, entry.name);
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) await walk(full);
        else if (entry.isFile() && supported.has(extname(entry.name).toLowerCase())) {
          const name = relative(base, full).split(sep).join('/');
          if (!query || name.toLowerCase().includes(query.toLowerCase())) files.push(name);
        }
      }
    }
    await walk(base);
    files.sort((a,b) => a.localeCompare(b,'vi',{numeric:true}) || a.localeCompare(b));
    return {source:'Case_mau', total:files.length, paths:files.slice(offset,offset+limit),
      nextOffset:offset+limit<files.length?offset+limit:null};
  }
  if (!path || isAbsolute(path) || path.includes(':') || path.split(/[\\/]/).some(p=>p==='..'))
    throw Error('CASE_RELATIVE_PATH_REQUIRED');
  const candidate = resolve(base,path);
  const full = await realpath(candidate);
  const rel = relative(base,full);
  if (!rel || isAbsolute(rel) || rel==='..' || rel.startsWith('..'+sep) ||
      full!==candidate || !(await lstat(full)).isFile() || !supported.has(extname(full).toLowerCase()))
    throw Error('CASE_FILE_NOT_ALLOWED');
  const file = await open(full,'r');
  try {
    const size = (await file.stat()).size;
    if(size>2_000_000)throw Error('CASE_FILE_TOO_LARGE');
    const raw=await file.readFile();
    const encoding=raw[0]===255&&raw[1]===254?'utf-16le':raw[0]===254&&raw[1]===255?'utf-16be':'utf-8';
    const body=new TextDecoder(encoding,{fatal:true}).decode(raw);
    const end=Math.min(offset+limit,body.length);
    return {source:'Case_mau', path:rel.split(sep).join('/'), offset, text:body.slice(offset,end),
      nextOffset:end<body.length?end:null};
  } finally {await file.close()}
}
