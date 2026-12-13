import path from 'node:path';

const categories = [
  ['Vídeos', new Set(['.mp4', '.mkv', '.avi', '.mov', '.webm'])],
  ['Imagens', new Set(['.png', '.jpg', '.jpeg', '.gif', '.webp', '.heic', '.svg'])],
  ['Áudio', new Set(['.mp3', '.wav', '.flac', '.m4a', '.ogg'])],
  ['Documentos', new Set(['.pdf', '.doc', '.docx', '.xls', '.xlsx', '.pptx', '.txt', '.odt'])],
  ['Instaladores e compactados', new Set(['.exe', '.msi', '.zip', '.7z', '.rar', '.iso', '.cab'])],
];
export class SpaceMap {
  constructor() { this.bytes = 0; this.files = 0; this.categories = new Map(); this.folders = new Map(); this.largest = []; this.byCategory = {}; this.similar = new Map(); }
  add(file, bytes, root, temporary = false) {
    const category = temporary ? 'Temporários' : categories.find(([, extensions]) => extensions.has(path.extname(file).toLowerCase()))?.[0] || 'Outros';
    this.files++; this.bytes += bytes;
    this.categories.set(category, (this.categories.get(category) || 0) + bytes);
    let folder = path.dirname(file);
    const relative = path.relative(root, folder).split(path.sep).filter(Boolean);
    folder = relative.length ? path.join(root, relative[0]) : root;
    if (this.folders.size >= 1000 && !this.folders.has(folder)) folder = 'Outras pastas';
    this.folders.set(folder, (this.folders.get(folder) || 0) + bytes);
    if (bytes > 0) { const group = this.byCategory[category] || []; group.push({ path: file, bytes, category }); group.sort((a, b) => b.bytes - a.bytes); group.length = Math.min(10, group.length); this.byCategory[category] = group; }
    if (bytes > 0) { this.largest.push({ path: file, bytes, category }); this.largest.sort((a, b) => b.bytes - a.bytes); this.largest.length = Math.min(20, this.largest.length); }
    // Suggestions only: matching names and sizes do not prove duplicate content.
    if (bytes >= 1024 * 1024 && this.similar.size < 10000) {
      const key = path.basename(file).toLowerCase() + ':' + bytes;
      const group = this.similar.get(key) || [];
      if (group.length < 5) group.push(file);
      this.similar.set(key, group);
    }
    return category;
  }
  result() {
    return { files: this.files, logicalBytes: this.bytes, categories: [...this.categories].map(([name, bytes]) => ({ name, bytes })).sort((a, b) => b.bytes - a.bytes), folders: [...this.folders].map(([path, bytes]) => ({ path, bytes })).sort((a, b) => b.bytes - a.bytes).slice(0, 20), largest: this.largest, largestByCategory: this.byCategory, similar: [...this.similar.values()].filter(group => group.length > 1).slice(0, 20), note: 'Tamanho lógico dos arquivos examinados, não o uso físico do disco. Análise pode ser parcial; itens sincronizados podem ocupar menos espaço local.' };
  }
}
