"""
Utility functions for SteganoPy.
Audio file handling, format conversion, data manipulation,
steganalysis detection, and multi-file operations.
"""

import wave
import struct
import hashlib
import os
import io
import zlib
import zipfile
import tempfile
import mimetypes
import subprocess
import numpy as np

# Magic number for identifying SteganoPy encoded files
MAGIC = b'STGN'
VERSION = 1

# Technique IDs
TECHNIQUE_LSB = 1
TECHNIQUE_PHASE = 2
TECHNIQUE_ECHO = 3
TECHNIQUE_SPREAD = 4

TECHNIQUE_NAMES = {
    TECHNIQUE_LSB: "LSB (Least Significant Bit)",
    TECHNIQUE_PHASE: "Phase Coding",
    TECHNIQUE_ECHO: "Echo Hiding",
    TECHNIQUE_SPREAD: "Spread Spectrum (DSSS)",
}

# Supported audio formats for auto-conversion
SUPPORTED_AUDIO_FORMATS = {
    '.wav', '.wave',    # Native
    '.mp3',             # MPEG Audio (requires ffmpeg)
    '.flac',            # Free Lossless Audio
    '.ogg', '.oga',     # Ogg Vorbis
    '.m4a', '.aac',     # AAC Audio
    '.wma',             # Windows Media Audio
    '.aiff', '.aif',    # Apple AIFF
}


def read_wav(filepath):
    """Read a WAV file and return params and samples as numpy array.

    Returns:
        tuple: (params, samples, sample_dtype)
            - params: wave._wave_params
            - samples: numpy array of audio samples
            - sample_dtype: numpy dtype of samples
    """
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Audio file not found: {filepath}")

    with wave.open(filepath, 'rb') as wf:
        params = wf.getparams()
        frames = wf.readframes(wf.getnframes())

    if params.sampwidth == 1:
        dtype = np.uint8
    elif params.sampwidth == 2:
        dtype = np.int16
    elif params.sampwidth == 4:
        dtype = np.int32
    else:
        raise ValueError(f"Unsupported sample width: {params.sampwidth} bytes")

    samples = np.frombuffer(frames, dtype=dtype).copy()
    return params, samples, dtype


def write_wav(filepath, params, samples):
    """Write samples to a WAV file with given parameters."""
    with wave.open(filepath, 'wb') as wf:
        wf.setparams(params)
        wf.writeframes(samples.tobytes())


def get_audio_info(filepath):
    """Get detailed information about an audio file."""
    params, samples, dtype = read_wav(filepath)

    duration = params.nframes / params.framerate
    file_size = os.path.getsize(filepath)

    return {
        'filepath': filepath,
        'filename': os.path.basename(filepath),
        'file_size': file_size,
        'file_size_human': format_size(file_size),
        'channels': params.nchannels,
        'sample_width': params.sampwidth,
        'sample_width_bits': params.sampwidth * 8,
        'framerate': params.framerate,
        'n_frames': params.nframes,
        'total_samples': len(samples),
        'duration': duration,
        'duration_human': format_duration(duration),
        'compression_type': params.comptype,
        'dtype': str(dtype),
        'sample_min': int(samples.min()),
        'sample_max': int(samples.max()),
    }


def build_header(technique_id, bits_per_sample, flags, data_length,
                 data_hash, filename=None, compress=False):
    """Build the SteganoPy data header.

    Header format:
        4 bytes  - Magic number 'STGN'
        1 byte   - Version
        1 byte   - Technique ID
        1 byte   - Bits per sample (LSB depth, 0 for non-LSB)
        1 byte   - Flags (bit 0: encrypted, bit 1: compressed, bit 2: is_file)
        4 bytes  - Filename length (0 if no filename)
        N bytes  - Filename (UTF-8, if filename length > 0)
        4 bytes  - Data length (uint32 big-endian)
        32 bytes - SHA-256 hash of original data
    Total: 44 bytes minimum + filename
    """
    header = struct.pack('>4sBBBB',
                         MAGIC,
                         VERSION,
                         technique_id,
                         bits_per_sample,
                         flags)

    # Filename
    if filename:
        fname_bytes = filename.encode('utf-8')
        header += struct.pack('>I', len(fname_bytes))
        header += fname_bytes
    else:
        header += struct.pack('>I', 0)

    # Data length and hash
    header += struct.pack('>I', data_length)
    header += data_hash

    return header


def parse_header(raw_data):
    """Parse a SteganoPy data header from raw bytes.

    Returns:
        dict with header fields and the offset where payload data begins.
    """
    if len(raw_data) < 44:
        raise ValueError("Data too short to contain a valid header")

    magic = raw_data[:4]
    if magic != MAGIC:
        raise ValueError("No hidden data found (invalid magic number)")

    version, technique, bps, flags = struct.unpack('>BBBB', raw_data[4:8])

    offset = 8

    # Filename
    fname_len = struct.unpack('>I', raw_data[offset:offset + 4])[0]
    offset += 4
    filename = None
    if fname_len > 0:
        if fname_len > 1024:
            raise ValueError("Invalid filename length (possibly corrupted data)")
        filename = raw_data[offset:offset + fname_len].decode('utf-8', errors='replace')
        offset += fname_len

    # Data length and hash
    data_length = struct.unpack('>I', raw_data[offset:offset + 4])[0]
    offset += 4

    data_hash = raw_data[offset:offset + 32]
    offset += 32

    return {
        'version': version,
        'technique': technique,
        'technique_name': TECHNIQUE_NAMES.get(technique, f"Unknown ({technique})"),
        'bits_per_sample': bps,
        'encrypted': bool(flags & 0x01),
        'compressed': bool(flags & 0x02),
        'is_file': bool(flags & 0x04),
        'filename': filename,
        'data_length': data_length,
        'data_hash': data_hash,
        'header_size': offset,
        'flags': flags,
    }


def data_to_bits(data):
    """Convert bytes to a numpy array of bits."""
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def bits_to_data(bits):
    """Convert a numpy array of bits back to bytes."""
    # Trim to multiple of 8
    trim = len(bits) - (len(bits) % 8)
    bits = bits[:trim]
    return np.packbits(bits).tobytes()


def compute_hash(data):
    """Compute SHA-256 hash of data."""
    return hashlib.sha256(data).digest()


def verify_hash(data, expected_hash):
    """Verify SHA-256 hash of data matches expected."""
    actual = compute_hash(data)
    return actual == expected_hash


def compress_data(data):
    """Compress data using zlib."""
    return zlib.compress(data, level=9)


def decompress_data(data):
    """Decompress zlib-compressed data."""
    return zlib.decompress(data)


def format_size(size_bytes):
    """Format bytes into human-readable size string."""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"


def format_duration(seconds):
    """Format seconds into human-readable duration."""
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes = int(seconds // 60)
    secs = seconds % 60
    if minutes < 60:
        return f"{minutes}m {secs:.1f}s"
    hours = minutes // 60
    mins = minutes % 60
    return f"{hours}h {mins}m {secs:.0f}s"


def snr_db(original, modified):
    """Calculate Signal-to-Noise Ratio in dB between original and modified signals."""
    original = original.astype(np.float64)
    modified = modified.astype(np.float64)
    noise = original - modified
    signal_power = np.mean(original ** 2)
    noise_power = np.mean(noise ** 2)
    if noise_power == 0:
        return float('inf')
    return 10 * np.log10(signal_power / noise_power)


def generate_test_wav(filepath, duration=5.0, frequency=440.0,
                      sample_rate=44100, channels=1, amplitude=0.5):
    """Generate a test WAV file with a sine wave.

    Useful for testing steganography without needing external audio files.
    """
    t = np.linspace(0, duration, int(sample_rate * duration), endpoint=False)
    signal = (amplitude * 32767 * np.sin(2 * np.pi * frequency * t)).astype(np.int16)

    if channels == 2:
        stereo = np.empty(len(signal) * 2, dtype=np.int16)
        stereo[0::2] = signal
        stereo[1::2] = signal
        signal = stereo

    with wave.open(filepath, 'wb') as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(signal.tobytes())

    return filepath


# ═══════════════════════════════════════════════════════════════
# Audio Format Conversion
# ═══════════════════════════════════════════════════════════════

def is_wav_file(filepath):
    """Check if a file is a WAV file."""
    ext = os.path.splitext(filepath)[1].lower()
    return ext in ('.wav', '.wave')


def convert_to_wav(input_path, output_path=None, sample_rate=44100,
                   channels=None, sample_width=2):
    """Convert any supported audio format to WAV.

    Tries multiple methods:
      1. soundfile (FLAC, OGG, WAV, AIFF)
      2. pydub (MP3, M4A, WMA - requires ffmpeg)
      3. ffmpeg directly via subprocess

    Args:
        input_path: Path to input audio file
        output_path: Path for output WAV file (auto-generated if None)
        sample_rate: Target sample rate (default: 44100)
        channels: Target channels (None = keep original)
        sample_width: Target sample width in bytes (default: 2 = 16-bit)

    Returns:
        str: Path to converted WAV file
    """
    if not os.path.exists(input_path):
        raise FileNotFoundError(f"Audio file not found: {input_path}")

    ext = os.path.splitext(input_path)[1].lower()

    if output_path is None:
        base = os.path.splitext(input_path)[0]
        output_path = f"{base}_converted.wav"

    # If already WAV, just copy or return
    if ext in ('.wav', '.wave'):
        if input_path != output_path:
            import shutil
            shutil.copy2(input_path, output_path)
        return output_path

    # Method 1: Try soundfile (handles FLAC, OGG, AIFF)
    try:
        import soundfile as sf
        data, sr = sf.read(input_path)
        if channels and data.ndim > 1 and data.shape[1] != channels:
            if channels == 1:
                data = data.mean(axis=1)
            elif channels == 2 and data.ndim == 1:
                data = np.column_stack([data, data])

        sf.write(output_path, data, sample_rate, subtype='PCM_16')
        return output_path
    except Exception:
        pass

    # Method 2: Try pydub (handles MP3, M4A, WMA)
    try:
        from pydub import AudioSegment
        audio = AudioSegment.from_file(input_path)
        audio = audio.set_frame_rate(sample_rate)
        audio = audio.set_sample_width(sample_width)
        if channels:
            audio = audio.set_channels(channels)
        audio.export(output_path, format='wav')
        return output_path
    except Exception:
        pass

    # Method 3: Try ffmpeg directly
    try:
        cmd = [
            'ffmpeg', '-y', '-i', input_path,
            '-ar', str(sample_rate),
            '-sample_fmt', 's16',
            '-acodec', 'pcm_s16le',
        ]
        if channels:
            cmd.extend(['-ac', str(channels)])
        cmd.append(output_path)

        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=120
        )
        if result.returncode == 0 and os.path.exists(output_path):
            return output_path
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    raise ValueError(
        f"Cannot convert '{ext}' format. "
        f"Install ffmpeg for broad audio format support: "
        f"sudo apt install ffmpeg"
    )


def get_audio_format(filepath):
    """Detect audio format and return info."""
    ext = os.path.splitext(filepath)[1].lower()
    mime_type = mimetypes.guess_type(filepath)[0] or 'unknown'

    format_names = {
        '.wav': 'WAV (Waveform Audio)',
        '.wave': 'WAV (Waveform Audio)',
        '.mp3': 'MP3 (MPEG Audio Layer 3)',
        '.flac': 'FLAC (Free Lossless Audio)',
        '.ogg': 'OGG Vorbis',
        '.oga': 'OGG Audio',
        '.m4a': 'M4A (MPEG-4 Audio)',
        '.aac': 'AAC (Advanced Audio Coding)',
        '.wma': 'WMA (Windows Media Audio)',
        '.aiff': 'AIFF (Audio Interchange)',
        '.aif': 'AIFF (Audio Interchange)',
    }

    return {
        'extension': ext,
        'format_name': format_names.get(ext, f'Unknown ({ext})'),
        'mime_type': mime_type,
        'is_wav': ext in ('.wav', '.wave'),
        'needs_conversion': ext not in ('.wav', '.wave'),
        'is_supported': ext in SUPPORTED_AUDIO_FORMATS,
    }


# ═══════════════════════════════════════════════════════════════
# Steganalysis Detection
# ═══════════════════════════════════════════════════════════════

def detect_lsb_steganography(filepath, confidence_threshold=0.05):
    """Detect LSB steganography using chi-square analysis.

    The chi-square test compares the distribution of LSB values
    against what would be expected in a natural audio signal.
    Steganographic embedding tends to equalize the distribution
    of values in pairs (2k, 2k+1), which this test detects.

    Args:
        filepath: Path to WAV file to analyze
        confidence_threshold: p-value threshold (default: 0.05)

    Returns:
        dict with detection results
    """
    params, samples, dtype = read_wav(filepath)

    if dtype == np.int16:
        # Analyze unsigned values
        unsigned = samples.astype(np.int32) + 32768
    elif dtype == np.uint8:
        unsigned = samples.astype(np.int32)
    else:
        unsigned = np.abs(samples.astype(np.int64))

    # Chi-square test on LSB pairs
    # Count occurrences of each value
    max_val = int(unsigned.max()) + 1
    hist = np.bincount(unsigned.flatten(), minlength=max_val)

    # Group into pairs: (0,1), (2,3), (4,5), ...
    n_pairs = len(hist) // 2
    chi_square = 0.0
    valid_pairs = 0

    for i in range(n_pairs):
        observed_even = hist[2 * i]
        observed_odd = hist[2 * i + 1]
        expected = (observed_even + observed_odd) / 2.0

        if expected > 5:  # Chi-square requires sufficient expected count
            chi_square += (observed_even - expected) ** 2 / expected
            chi_square += (observed_odd - expected) ** 2 / expected
            valid_pairs += 1

    # Calculate p-value using chi-square distribution
    # degrees of freedom = valid_pairs
    if valid_pairs > 0:
        from scipy.stats import chi2
        p_value = 1.0 - chi2.cdf(chi_square, valid_pairs)
    else:
        p_value = 1.0

    # Analyze LSB distribution
    lsb_values = unsigned & 1
    ones_ratio = np.mean(lsb_values)

    # Analyze LSB randomness (runs test)
    lsb_flat = lsb_values.flatten()
    runs = 1
    for i in range(1, len(lsb_flat)):
        if lsb_flat[i] != lsb_flat[i - 1]:
            runs += 1
    expected_runs = (2 * np.sum(lsb_flat) * np.sum(1 - lsb_flat)) / len(lsb_flat) + 1
    runs_ratio = runs / expected_runs if expected_runs > 0 else 1.0

    # Combined detection
    is_suspicious = p_value < confidence_threshold
    lsb_anomaly = abs(ones_ratio - 0.5) < 0.01  # Very close to 50/50
    runs_anomaly = abs(runs_ratio - 1.0) < 0.05  # Very close to expected

    detection_score = 0.0
    if is_suspicious:
        detection_score += 0.5
    if lsb_anomaly:
        detection_score += 0.3
    if runs_anomaly:
        detection_score += 0.2

    if detection_score >= 0.7:
        verdict = "LIKELY CONTAINS hidden data"
        confidence = "High"
    elif detection_score >= 0.4:
        verdict = "POSSIBLY contains hidden data"
        confidence = "Medium"
    else:
        verdict = "No steganography detected"
        confidence = "Low (clean)"

    return {
        'verdict': verdict,
        'confidence': confidence,
        'detection_score': round(detection_score, 2),
        'chi_square': round(chi_square, 4),
        'p_value': round(p_value, 6),
        'lsb_ones_ratio': round(ones_ratio, 6),
        'runs_ratio': round(runs_ratio, 4),
        'is_suspicious': is_suspicious,
        'lsb_anomaly': lsb_anomaly,
        'runs_anomaly': runs_anomaly,
        'valid_pairs_analyzed': valid_pairs,
        'total_samples': len(samples),
    }


# ═══════════════════════════════════════════════════════════════
# Multi-File Operations
# ═══════════════════════════════════════════════════════════════

def bundle_files(file_paths, compression=zipfile.ZIP_DEFLATED):
    """Bundle multiple files into a single zip archive in memory.

    Args:
        file_paths: List of file paths to bundle
        compression: ZIP compression method

    Returns:
        tuple: (zip_bytes, file_info_list)
    """
    buffer = io.BytesIO()
    file_info = []

    with zipfile.ZipFile(buffer, 'w', compression) as zf:
        for path in file_paths:
            if not os.path.exists(path):
                raise FileNotFoundError(f"File not found: {path}")

            filename = os.path.basename(path)
            file_size = os.path.getsize(path)
            mime_type = mimetypes.guess_type(path)[0] or 'application/octet-stream'

            zf.write(path, filename)

            file_info.append({
                'filename': filename,
                'original_size': file_size,
                'mime_type': mime_type,
            })

    zip_bytes = buffer.getvalue()

    return zip_bytes, file_info


def extract_bundle(zip_bytes, output_dir):
    """Extract a zip bundle to a directory.

    Args:
        zip_bytes: bytes of zip archive
        output_dir: Directory to extract files to

    Returns:
        list of extracted file paths
    """
    os.makedirs(output_dir, exist_ok=True)
    buffer = io.BytesIO(zip_bytes)
    extracted = []

    with zipfile.ZipFile(buffer, 'r') as zf:
        for info in zf.infolist():
            # Security: prevent path traversal
            safe_name = os.path.basename(info.filename)
            if not safe_name:
                continue

            output_path = os.path.join(output_dir, safe_name)

            # Handle duplicates
            if os.path.exists(output_path):
                base, ext = os.path.splitext(safe_name)
                counter = 1
                while os.path.exists(output_path):
                    output_path = os.path.join(output_dir, f"{base}_{counter}{ext}")
                    counter += 1

            with open(output_path, 'wb') as f:
                f.write(zf.read(info.filename))

            extracted.append(output_path)

    return extracted


def detect_file_type(data):
    """Detect file type from binary data using magic bytes."""
    signatures = {
        b'\x89PNG': ('image/png', '.png', 'PNG Image'),
        b'\xff\xd8\xff': ('image/jpeg', '.jpg', 'JPEG Image'),
        b'GIF87a': ('image/gif', '.gif', 'GIF Image'),
        b'GIF89a': ('image/gif', '.gif', 'GIF Image'),
        b'%PDF': ('application/pdf', '.pdf', 'PDF Document'),
        b'PK\x03\x04': ('application/zip', '.zip', 'ZIP Archive'),
        b'\x1f\x8b': ('application/gzip', '.gz', 'GZIP Archive'),
        b'Rar!': ('application/rar', '.rar', 'RAR Archive'),
        b'7z\xbc\xaf': ('application/x-7z', '.7z', '7-Zip Archive'),
        b'\x00\x00\x01\x00': ('image/x-icon', '.ico', 'Icon File'),
        b'RIFF': ('audio/wav', '.wav', 'WAV Audio'),
        b'ID3': ('audio/mpeg', '.mp3', 'MP3 Audio'),
        b'fLaC': ('audio/flac', '.flac', 'FLAC Audio'),
        b'OggS': ('audio/ogg', '.ogg', 'OGG Audio'),
        b'\x42\x4d': ('image/bmp', '.bmp', 'BMP Image'),
    }

    for magic, (mime, ext, desc) in signatures.items():
        if data[:len(magic)] == magic:
            return {'mime_type': mime, 'extension': ext, 'description': desc}

    # Try text detection
    try:
        data[:256].decode('utf-8')
        return {'mime_type': 'text/plain', 'extension': '.txt', 'description': 'Text File'}
    except (UnicodeDecodeError, AttributeError):
        pass

    return {'mime_type': 'application/octet-stream', 'extension': '.bin', 'description': 'Binary File'}
