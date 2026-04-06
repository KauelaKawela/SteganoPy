/**
 * SteganoPy Web Interface v2
 * Enhanced with multi-cipher, spread spectrum, steganalysis, multi-file support
 */

const state = {
    activeTab: 'encode',
    encodeAudioFile: null,
    encodeSecretFile: null,  // Can be FileList for multi-file
    decodeAudioFile: null,
    detectAudioFile: null,
    analyzeAudioFile: null,
    audioContext: null,
};

document.addEventListener('DOMContentLoaded', () => {
    initTabs();
    initUploadZones();
    initParticles();
    initEventListeners();
});

// ── Tabs ─────────────────────────────────────────────────
function initTabs() {
    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });
}

function switchTab(tabId) {
    state.activeTab = tabId;
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    document.querySelector(`[data-tab="${tabId}"]`).classList.add('active');
    document.getElementById(`tab-${tabId}`).classList.add('active');
}

// ── Upload Zones ─────────────────────────────────────────
function initUploadZones() {
    document.querySelectorAll('.upload-zone').forEach(zone => {
        const input = zone.querySelector('input[type="file"]');
        const target = zone.dataset.target;

        zone.addEventListener('click', () => input.click());
        zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('drag-over'); });
        zone.addEventListener('dragleave', () => zone.classList.remove('drag-over'));

        zone.addEventListener('drop', e => {
            e.preventDefault();
            zone.classList.remove('drag-over');
            if (e.dataTransfer.files.length > 0) {
                if (target === 'encodeSecretFile') {
                    handleMultiFileSelect(e.dataTransfer.files, target, zone);
                } else {
                    handleFileSelect(e.dataTransfer.files[0], target, zone);
                }
            }
        });

        input.addEventListener('change', e => {
            if (e.target.files.length > 0) {
                if (target === 'encodeSecretFile') {
                    handleMultiFileSelect(e.target.files, target, zone);
                } else {
                    handleFileSelect(e.target.files[0], target, zone);
                }
            }
        });
    });
}

function handleFileSelect(file, target, zone) {
    state[target] = file;
    zone.classList.add('has-file');
    let el = zone.querySelector('.upload-filename');
    if (!el) { el = document.createElement('div'); el.className = 'upload-filename'; zone.appendChild(el); }
    el.textContent = `📁 ${file.name} (${formatSize(file.size)})`;
    const canvasId = zone.dataset.waveform;
    if (canvasId && (file.name.toLowerCase().endsWith('.wav') || file.name.toLowerCase().endsWith('.wave'))) {
        drawWaveform(file, canvasId);
    }
}

function handleMultiFileSelect(files, target, zone) {
    state[target] = files;
    zone.classList.add('has-file');
    let el = zone.querySelector('.upload-filename');
    if (!el) { el = document.createElement('div'); el.className = 'upload-filename'; zone.appendChild(el); }
    if (files.length === 1) {
        el.textContent = `📁 ${files[0].name} (${formatSize(files[0].size)})`;
    } else {
        let totalSize = 0;
        for (let f of files) totalSize += f.size;
        el.textContent = `📦 ${files.length} files (${formatSize(totalSize)})`;
    }
}

// ── Waveform ─────────────────────────────────────────────
async function drawWaveform(file, canvasId) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const container = canvas.parentElement;
    canvas.width = container.clientWidth - 32;
    canvas.height = 120;
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#4a5278'; ctx.font = '12px Inter'; ctx.textAlign = 'center';
    ctx.fillText('Loading waveform...', canvas.width / 2, canvas.height / 2);
    try {
        if (!state.audioContext) state.audioContext = new (window.AudioContext || window.webkitAudioContext)();
        const buf = await file.arrayBuffer();
        const audio = await state.audioContext.decodeAudioData(buf);
        renderWaveform(ctx, canvas.width, canvas.height, audio.getChannelData(0));
    } catch (e) {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        ctx.fillStyle = '#ff4757'; ctx.fillText('Could not render waveform', canvas.width / 2, canvas.height / 2);
    }
}

function renderWaveform(ctx, w, h, data) {
    ctx.clearRect(0, 0, w, h);
    const cy = h / 2, amp = h * 0.4, step = Math.max(1, Math.floor(data.length / w));
    const grad = ctx.createLinearGradient(0, 0, w, 0);
    grad.addColorStop(0, '#00d4ff'); grad.addColorStop(0.5, '#7b2ff7'); grad.addColorStop(1, '#ff2daa');
    ctx.strokeStyle = 'rgba(100,120,200,0.1)'; ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(0, cy); ctx.lineTo(w, cy); ctx.stroke();
    ctx.fillStyle = grad;
    for (let i = 0; i < w; i++) {
        let min = 1, max = -1;
        for (let j = 0; j < step; j++) { const v = data[i*step+j]||0; if(v<min)min=v; if(v>max)max=v; }
        const top = cy - max*amp, bot = cy - min*amp;
        ctx.globalAlpha = 0.7 + Math.abs(max-min)*0.3;
        ctx.fillRect(i, top, 1, Math.max(1, bot-top));
    }
    ctx.globalAlpha = 1;
}

// ── Encode ───────────────────────────────────────────────
async function encodeData() {
    if (!state.encodeAudioFile) { showToast('Select a carrier audio file', 'error'); return; }
    const message = document.getElementById('encode-message').value;
    const secretFiles = state.encodeSecretFile;
    if (!message && !secretFiles) { showToast('Enter a message or select file(s)', 'error'); return; }

    const technique = document.getElementById('encode-technique').value;
    const bits = document.getElementById('encode-bits').value;
    const password = document.getElementById('encode-password').value;
    const cipher = document.getElementById('encode-cipher').value;
    const compress = document.getElementById('encode-compress').checked;
    const chipRate = document.getElementById('encode-chip-rate').value;
    const seed = document.getElementById('encode-seed').value;

    const fd = new FormData();
    fd.append('audio', state.encodeAudioFile);
    fd.append('technique', technique);
    fd.append('bits', bits);
    fd.append('cipher', cipher);
    fd.append('compress', compress ? 'true' : 'false');
    fd.append('chip_rate', chipRate);
    fd.append('seed', seed);
    if (password) fd.append('password', password);
    if (message) fd.append('message', message);

    if (secretFiles) {
        if (secretFiles instanceof FileList || Array.isArray(secretFiles)) {
            for (let f of secretFiles) fd.append('secret_file', f);
        } else {
            fd.append('secret_file', secretFiles);
        }
    }

    showLoading('Encoding data into audio...');
    try {
        const res = await fetch('/api/encode', { method: 'POST', body: fd });
        const result = await res.json();
        hideLoading();
        if (res.ok) { displayEncodeResult(result); showToast('Encoded successfully! ✓', 'success'); }
        else showToast(result.error || 'Encoding failed', 'error');
    } catch (e) { hideLoading(); showToast('Network error: ' + e.message, 'error'); }
}

function displayEncodeResult(r) {
    const panel = document.getElementById('encode-result');
    panel.classList.add('visible');
    document.getElementById('encode-result-body').innerHTML = `
        <tr><td>Technique</td><td>${r.technique||'N/A'}</td></tr>
        ${r.bits_per_sample?`<tr><td>LSB Depth</td><td>${r.bits_per_sample} bit(s)</td></tr>`:''}
        ${r.chip_rate?`<tr><td>Chip Rate</td><td>${r.chip_rate}</td></tr>`:''}
        <tr><td>Original Size</td><td>${formatSize(r.original_data_size)}</td></tr>
        <tr><td>Payload Size</td><td>${formatSize(r.payload_size)}</td></tr>
        <tr><td>Compressed</td><td>${r.compressed?'✓ Yes':'No'}</td></tr>
        <tr><td>Cipher</td><td>${r.cipher||'None'}</td></tr>
        <tr><td>Capacity Used</td><td>${r.capacity_used_percent}%</td></tr>
        <tr><td>SNR</td><td>${r.snr_db} dB</td></tr>
        ${r.total_files?`<tr><td>Files Bundled</td><td>📦 ${r.total_files}</td></tr>`:''}`;
    if (r.output_filename) {
        const btn = document.getElementById('encode-download-btn');
        btn.style.display = 'inline-flex';
        btn.onclick = () => window.location.href = `/api/download/${r.output_filename}`;
    }
    const fill = document.getElementById('encode-capacity-fill');
    if (fill) fill.style.width = `${Math.min(100, r.capacity_used_percent)}%`;
    panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

// ── Decode ───────────────────────────────────────────────
async function decodeData() {
    if (!state.decodeAudioFile) { showToast('Select an audio file', 'error'); return; }
    const password = document.getElementById('decode-password').value;
    const fd = new FormData();
    fd.append('audio', state.decodeAudioFile);
    if (password) fd.append('password', password);

    showLoading('Decoding hidden data...');
    try {
        const res = await fetch('/api/decode', { method: 'POST', body: fd });
        const result = await res.json();
        hideLoading();
        if (res.ok) { displayDecodeResult(result); showToast('Decoded! ✓', 'success'); }
        else showToast(result.error || 'Decoding failed', 'error');
    } catch (e) { hideLoading(); showToast('Network error: ' + e.message, 'error'); }
}

function displayDecodeResult(r) {
    const panel = document.getElementById('decode-result');
    panel.classList.add('visible');
    document.getElementById('decode-result-body').innerHTML = `
        <tr><td>Technique</td><td>${r.technique_name||r.technique}</td></tr>
        <tr><td>Data Size</td><td>${r.data_size_human}</td></tr>
        <tr><td>Encrypted</td><td>${r.encrypted?'🔓 Decrypted':'No'}</td></tr>
        <tr><td>Compressed</td><td>${r.compressed?'📦 Decompressed':'No'}</td></tr>
        <tr><td>Hash</td><td>${r.hash_verified?'✓ Verified':'✗ Failed'}</td></tr>
        <tr><td>Type</td><td>${r.is_bundle?'📦 Bundle':r.is_file?'📄 File':'💬 Text'}</td></tr>
        ${r.filename?`<tr><td>Filename</td><td>${r.filename}</td></tr>`:''}
        ${r.detected_type?`<tr><td>File Type</td><td>${r.detected_type.description} (${r.detected_type.mime_type})</td></tr>`:''}`;

    const msgEl = document.getElementById('decoded-message');
    if (r.is_bundle) {
        msgEl.innerHTML = `<div style="text-align:center;padding:1rem;">
            <div style="font-size:2rem;margin-bottom:0.5rem;">📦</div>
            <div>Extracted <strong>${(r.extracted_files||[]).length} files</strong></div>
            ${(r.extracted_files||[]).map(f=>`<div style="color:var(--accent-green);font-size:0.8rem;">✓ ${f}</div>`).join('')}
        </div>`;
    } else if (r.is_file) {
        msgEl.innerHTML = `<div style="text-align:center;padding:1rem;">
            <div style="font-size:2rem;margin-bottom:0.5rem;">📄</div>
            <div>File: <strong>${r.filename||'file'}</strong> (${r.data_size_human})</div>
            ${r.download_filename?`<button class="btn btn-success" style="margin-top:1rem;" onclick="window.location.href='/api/download/${encodeURIComponent(r.download_filename)}'">⬇ Download</button>`:''}
        </div>`;
    } else {
        msgEl.textContent = r.message || '';
    }
    panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

// ── Detect ───────────────────────────────────────────────
async function detectSteganography() {
    if (!state.detectAudioFile) { showToast('Select an audio file to scan', 'error'); return; }
    const fd = new FormData();
    fd.append('audio', state.detectAudioFile);

    showLoading('Running steganalysis...');
    try {
        const res = await fetch('/api/detect', { method: 'POST', body: fd });
        const result = await res.json();
        hideLoading();
        if (res.ok) { displayDetectResult(result); showToast('Analysis complete ✓', 'success'); }
        else showToast(result.error || 'Detection failed', 'error');
    } catch (e) { hideLoading(); showToast('Network error: ' + e.message, 'error'); }
}

function displayDetectResult(r) {
    const panel = document.getElementById('detect-result');
    panel.classList.add('visible');

    const icon = document.getElementById('detect-status-icon');
    const verdict = document.getElementById('detect-verdict');

    if (r.detection_score >= 0.7) {
        icon.className = 'status-icon error'; icon.textContent = '⚠';
        verdict.innerHTML = `<span style="color:var(--accent-red)">${r.verdict}</span>`;
    } else if (r.detection_score >= 0.4) {
        icon.className = 'status-icon'; icon.style.background = 'rgba(255,138,0,0.15)'; icon.style.color = 'var(--accent-orange)'; icon.textContent = '?';
        verdict.innerHTML = `<span style="color:var(--accent-orange)">${r.verdict}</span>`;
    } else {
        icon.className = 'status-icon success'; icon.textContent = '✓';
        verdict.innerHTML = `<span style="color:var(--accent-green)">${r.verdict}</span>`;
    }

    document.getElementById('detect-result-body').innerHTML = `
        <tr><td>Detection Score</td><td><strong>${r.detection_score}/1.0</strong></td></tr>
        <tr><td>Confidence</td><td>${r.confidence}</td></tr>
        <tr><td colspan="2" style="height:0.5rem;border:none;"></td></tr>
        <tr><td>Chi-Square Value</td><td>${r.chi_square}</td></tr>
        <tr><td>P-Value</td><td>${r.p_value}</td></tr>
        <tr><td>Chi-Square Suspicious</td><td>${r.is_suspicious?'⚠ Yes':'✓ No'}</td></tr>
        <tr><td colspan="2" style="height:0.5rem;border:none;"></td></tr>
        <tr><td>LSB 1s Ratio</td><td>${r.lsb_ones_ratio} <span style="color:var(--text-muted)">(expected: ~0.5)</span></td></tr>
        <tr><td>LSB Anomaly</td><td>${r.lsb_anomaly?'⚠ Detected':'✓ Normal'}</td></tr>
        <tr><td>Runs Ratio</td><td>${r.runs_ratio} <span style="color:var(--text-muted)">(expected: ~1.0)</span></td></tr>
        <tr><td>Runs Anomaly</td><td>${r.runs_anomaly?'⚠ Detected':'✓ Normal'}</td></tr>
        <tr><td colspan="2" style="height:0.5rem;border:none;"></td></tr>
        <tr><td>Samples Analyzed</td><td>${(r.total_samples||0).toLocaleString()}</td></tr>
        <tr><td>Valid Pairs</td><td>${(r.valid_pairs_analyzed||0).toLocaleString()}</td></tr>`;
    panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

// ── Analyze ──────────────────────────────────────────────
async function analyzeAudio() {
    if (!state.analyzeAudioFile) { showToast('Select an audio file', 'error'); return; }
    const fd = new FormData();
    fd.append('audio', state.analyzeAudioFile);
    showLoading('Analyzing...');
    try {
        const res = await fetch('/api/analyze', { method: 'POST', body: fd });
        const result = await res.json();
        hideLoading();
        if (res.ok) { displayAnalysisResult(result); showToast('Done ✓', 'success'); }
        else showToast(result.error, 'error');
    } catch (e) { hideLoading(); showToast(e.message, 'error'); }
}

function displayAnalysisResult(r) {
    const panel = document.getElementById('analyze-result');
    panel.classList.add('visible');
    const info = r.audio_info;
    document.getElementById('analyze-info-grid').innerHTML = `
        <div class="info-card"><div class="value">${info.duration_human}</div><div class="label">Duration</div></div>
        <div class="info-card"><div class="value">${info.framerate.toLocaleString()}</div><div class="label">Sample Rate</div></div>
        <div class="info-card"><div class="value">${info.channels===2?'Stereo':'Mono'}</div><div class="label">Channels</div></div>
        <div class="info-card"><div class="value">${info.sample_width_bits}-bit</div><div class="label">Bit Depth</div></div>
        <div class="info-card"><div class="value">${info.file_size_human}</div><div class="label">File Size</div></div>
        <div class="info-card"><div class="value">${info.total_samples.toLocaleString()}</div><div class="label">Samples</div></div>`;

    const c = r.capacities; let rows = '';
    if(c.lsb){
        rows+=`<tr><td>LSB (1-bit)</td><td>${c.lsb['1_bit']?.human||'N/A'}</td><td><span class="badge badge-high">Excellent</span></td><td><span class="badge badge-low">Low</span></td></tr>`;
        rows+=`<tr><td>LSB (2-bit)</td><td>${c.lsb['2_bit']?.human||'N/A'}</td><td><span class="badge badge-medium">Good</span></td><td><span class="badge badge-low">Low</span></td></tr>`;
        rows+=`<tr><td>LSB (4-bit)</td><td>${c.lsb['4_bit']?.human||'N/A'}</td><td><span class="badge badge-low">Fair</span></td><td><span class="badge badge-low">Low</span></td></tr>`;
    }
    if(c.phase) rows+=`<tr><td>Phase Coding</td><td>${c.phase.human||'N/A'}</td><td><span class="badge badge-high">Excellent</span></td><td><span class="badge badge-medium">Medium</span></td></tr>`;
    if(c.echo) rows+=`<tr><td>Echo Hiding</td><td>${c.echo.human||'N/A'}</td><td><span class="badge badge-high">Excellent</span></td><td><span class="badge badge-medium">Medium</span></td></tr>`;
    if(c.spread) rows+=`<tr><td>Spread Spectrum</td><td>${c.spread.human||'N/A'}</td><td><span class="badge badge-high">Excellent</span></td><td><span class="badge badge-high">High</span></td></tr>`;
    document.getElementById('analyze-capacity-body').innerHTML = rows;
    panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

// ── Generate Test ────────────────────────────────────────
async function generateTestAudio() {
    const fd = new FormData();
    fd.append('duration', document.getElementById('test-duration')?.value || 10);
    fd.append('frequency', document.getElementById('test-frequency')?.value || 440);
    showLoading('Generating...');
    try {
        const res = await fetch('/api/generate-test', { method: 'POST', body: fd });
        const r = await res.json();
        hideLoading();
        if (res.ok) { showToast(r.message, 'success'); window.location.href=`/api/download/${r.filename}`; }
        else showToast(r.error, 'error');
    } catch (e) { hideLoading(); showToast(e.message, 'error'); }
}

// ── Particles ────────────────────────────────────────────
function initParticles() {
    const c = document.getElementById('particles'); if(!c)return;
    const colors = ['#00d4ff','#7b2ff7','#ff2daa','#00e88f'];
    for (let i=0;i<25;i++) {
        const p = document.createElement('div'); p.className='particle';
        p.style.left=`${Math.random()*100}%`;
        p.style.animationDelay=`${Math.random()*8}s`;
        p.style.animationDuration=`${6+Math.random()*6}s`;
        p.style.background=colors[Math.floor(Math.random()*colors.length)];
        const s=`${1+Math.random()*3}px`; p.style.width=s; p.style.height=s;
        c.appendChild(p);
    }
}

// ── Events ───────────────────────────────────────────────
function initEventListeners() {
    const ts = document.getElementById('encode-technique');
    if (ts) ts.addEventListener('change', e => {
        const v = e.target.value;
        document.getElementById('bits-group').style.display = v==='lsb'?'block':'none';
        document.getElementById('spread-options').style.display = v==='spread'?'grid':'none';
    });
}

// ── Helpers ──────────────────────────────────────────────
function showLoading(t) { const o=document.getElementById('loading-overlay'); o.querySelector('.loading-text').textContent=t||'Processing...'; o.classList.add('visible'); }
function hideLoading() { document.getElementById('loading-overlay').classList.remove('visible'); }
function showToast(m,t='info') { const el=document.getElementById('toast'); el.textContent=m; el.className=`toast ${t} visible`; setTimeout(()=>el.classList.remove('visible'),4000); }
function formatSize(b) { if(!b)return '0 B'; const u=['B','KB','MB','GB']; const i=Math.floor(Math.log(b)/Math.log(1024)); return `${(b/Math.pow(1024,i)).toFixed(1)} ${u[i]}`; }
