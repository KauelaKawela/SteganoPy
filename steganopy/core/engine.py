"""
SteganoPy Engine v2 - Enhanced unified interface.

New in v2:
  - Spread Spectrum (DSSS) technique
  - 6 encryption algorithms (AES-GCM, AES-CBC, ChaCha20, 3DES, Blowfish, XOR)
  - Auto audio format conversion (MP3, FLAC, OGG, M4A → WAV)
  - Steganalysis detection (chi-square, runs test)
  - Multi-file bundling (zip + hide)
  - File type detection
"""

import os
import tempfile
from .lsb import LSBSteganography
from .phase_coding import PhaseCodingSteganography
from .echo_hiding import EchoHidingSteganography
from .spread_spectrum import SpreadSpectrumSteganography
from .crypto import (
    CryptoManager, CIPHER_NAMES, CIPHER_DESCRIPTIONS,
    DEFAULT_CIPHER, CIPHER_AES_GCM
)
from .utils import (
    get_audio_info, parse_header, detect_lsb_steganography,
    convert_to_wav, is_wav_file, get_audio_format,
    bundle_files, extract_bundle, detect_file_type,
    format_size, format_duration, generate_test_wav,
    TECHNIQUE_LSB, TECHNIQUE_PHASE, TECHNIQUE_ECHO, TECHNIQUE_SPREAD,
    TECHNIQUE_NAMES, SUPPORTED_AUDIO_FORMATS,
)


class SteganographyEngine:
    """Enhanced steganography engine with multi-technique, multi-cipher support.

    Usage:
        engine = SteganographyEngine()

        # Encode text with AES-256-GCM (default)
        result = engine.encode_text('carrier.wav', 'secret', 'output.wav',
                                     password='pass123')

        # Encode with ChaCha20-Poly1305
        result = engine.encode_text('carrier.wav', 'secret', 'output.wav',
                                     password='pass123', cipher='chacha20')

        # Encode file (any format)
        result = engine.encode_file('carrier.mp3', 'secret.pdf', 'output.wav')

        # Encode multiple files at once
        result = engine.encode_files('carrier.wav',
                                      ['file1.pdf', 'file2.jpg'],
                                      'output.wav', password='pass')

        # Decode (auto-detects everything)
        result = engine.decode('output.wav')

        # Detect steganography
        result = engine.detect('suspicious.wav')
    """

    TECHNIQUES = {
        'lsb': TECHNIQUE_LSB,
        'phase': TECHNIQUE_PHASE,
        'echo': TECHNIQUE_ECHO,
        'spread': TECHNIQUE_SPREAD,
    }

    def __init__(self, technique='lsb', **kwargs):
        """Initialize the steganography engine.

        Args:
            technique: 'lsb', 'phase', 'echo', or 'spread'
            **kwargs: Technique-specific parameters:
                LSB: bits_per_sample (1-4, default: 1)
                Phase: segment_size (power of 2, default: 256)
                Echo: d0, d1, decay, segment_size
                Spread: chip_rate (default: 64), amplitude, seed
        """
        self.technique_name = technique.lower()

        if self.technique_name == 'lsb':
            bps = kwargs.get('bits_per_sample', 1)
            self.engine = LSBSteganography(bits_per_sample=bps)
        elif self.technique_name == 'phase':
            seg_size = kwargs.get('segment_size', 256)
            self.engine = PhaseCodingSteganography(segment_size=seg_size)
        elif self.technique_name == 'echo':
            self.engine = EchoHidingSteganography(
                d0=kwargs.get('d0', 150),
                d1=kwargs.get('d1', 200),
                decay=kwargs.get('decay', 0.5),
                segment_size=kwargs.get('segment_size', 8192),
            )
        elif self.technique_name == 'spread':
            self.engine = SpreadSpectrumSteganography(
                chip_rate=kwargs.get('chip_rate', 64),
                amplitude=kwargs.get('amplitude', 0.02),
                seed=kwargs.get('seed', 42),
            )
        else:
            raise ValueError(
                f"Unknown technique: '{technique}'. "
                f"Use 'lsb', 'phase', 'echo', or 'spread'."
            )

        self.crypto = CryptoManager()
        self._temp_files = []

    def __del__(self):
        """Cleanup temporary files."""
        for f in self._temp_files:
            try:
                if os.path.exists(f):
                    os.remove(f)
            except Exception:
                pass

    def _ensure_wav(self, audio_path):
        """Ensure audio file is WAV, convert if needed."""
        if is_wav_file(audio_path):
            return audio_path

        fmt = get_audio_format(audio_path)
        if not fmt['is_supported']:
            raise ValueError(
                f"Unsupported audio format: {fmt['extension']}. "
                f"Supported formats: {', '.join(sorted(SUPPORTED_AUDIO_FORMATS))}"
            )

        # Convert to temporary WAV
        temp_dir = os.path.dirname(audio_path)
        base = os.path.splitext(os.path.basename(audio_path))[0]
        wav_path = os.path.join(temp_dir, f"{base}_temp_converted.wav")

        wav_path = convert_to_wav(audio_path, wav_path)
        self._temp_files.append(wav_path)
        return wav_path

    # ── Text Encoding ────────────────────────────────────────

    def encode_text(self, audio_path, text, output_path,
                    password=None, cipher='aes-gcm', compress=True):
        """Encode text message into audio file.

        Args:
            audio_path: Path to carrier audio file (any supported format)
            text: Secret text message
            output_path: Path for output WAV file
            password: Optional encryption password
            cipher: Cipher algorithm name (default: 'aes-gcm')
            compress: Whether to compress data

        Returns:
            dict with encoding results
        """
        data = text.encode('utf-8')
        return self._encode(audio_path, data, output_path,
                            password=password, cipher=cipher,
                            compress=compress,
                            is_file=False, filename=None)

    # ── Single File Encoding ─────────────────────────────────

    def encode_file(self, audio_path, file_path, output_path,
                    password=None, cipher='aes-gcm', compress=True):
        """Encode a single file into audio.

        Supports hiding ANY file type: PDF, images, documents,
        executables, archives, etc.
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")

        with open(file_path, 'rb') as f:
            data = f.read()

        filename = os.path.basename(file_path)
        return self._encode(audio_path, data, output_path,
                            password=password, cipher=cipher,
                            compress=compress,
                            is_file=True, filename=filename)

    # ── Multi-File Encoding ──────────────────────────────────

    def encode_files(self, audio_path, file_paths, output_path,
                     password=None, cipher='aes-gcm', compress=True):
        """Encode multiple files into audio by bundling them as a zip.

        Args:
            audio_path: Path to carrier audio file
            file_paths: List of file paths to hide
            output_path: Path for output WAV file
            password: Optional encryption password
            cipher: Cipher algorithm name
            compress: Whether to compress

        Returns:
            dict with encoding results
        """
        # Bundle files into zip
        zip_data, file_info = bundle_files(file_paths)

        result = self._encode(audio_path, zip_data, output_path,
                               password=password, cipher=cipher,
                               compress=compress,
                               is_file=True,
                               filename=f"bundle_{len(file_paths)}_files.zip")

        result['bundled_files'] = file_info
        result['total_files'] = len(file_paths)
        return result

    # ── Decoding ─────────────────────────────────────────────

    def decode(self, audio_path, password=None, output_dir=None):
        """Decode hidden data from audio file.

        Auto-detects technique and cipher algorithm.

        Args:
            audio_path: Path to audio file with hidden data
            password: Decryption password (if encrypted)
            output_dir: Directory to save extracted files

        Returns:
            dict with decoded data and metadata
        """
        wav_path = self._ensure_wav(audio_path)

        # Try each technique
        result = None
        errors = []

        engines = [
            ('lsb_1', lambda: LSBSteganography(bits_per_sample=1)),
            ('lsb_2', lambda: LSBSteganography(bits_per_sample=2)),
            ('lsb_3', lambda: LSBSteganography(bits_per_sample=3)),
            ('lsb_4', lambda: LSBSteganography(bits_per_sample=4)),
            ('phase', lambda: PhaseCodingSteganography()),
            ('echo', lambda: EchoHidingSteganography()),
            ('spread_32', lambda: SpreadSpectrumSteganography(chip_rate=32)),
            ('spread_64', lambda: SpreadSpectrumSteganography(chip_rate=64)),
            ('spread_128', lambda: SpreadSpectrumSteganography(chip_rate=128)),
            ('spread_256', lambda: SpreadSpectrumSteganography(chip_rate=256)),
        ]

        for name, engine_factory in engines:
            try:
                engine = engine_factory()
                result = engine.decode(wav_path)
                break
            except (ValueError, Exception) as e:
                errors.append(f"{name}: {str(e)}")
                continue

        if result is None:
            raise ValueError(
                "Could not decode hidden data. Tried all techniques.\n"
                "Errors:\n" + "\n".join(f"  - {e}" for e in errors)
            )

        # Decrypt if needed
        if result['encrypted']:
            if password is None:
                # Return metadata without decrypting
                result['needs_password'] = True
                result['cipher_name'] = CryptoManager.get_cipher_name(
                    result['data'][0] if result['data'] else 0
                )
                return result
            result['data'] = CryptoManager.decrypt(result['data'], password)
            result['cipher_name'] = CryptoManager.get_cipher_name(
                result['data'][0] if len(result.get('_raw_encrypted', b'')) > 0 else CIPHER_AES_GCM
            )

        # Detect file type
        if result['data']:
            file_type = detect_file_type(result['data'])
            result['detected_type'] = file_type

        # Handle file output
        if result['is_file'] and output_dir:
            filename = result.get('filename', 'extracted_file')
            output_path = os.path.join(output_dir, filename)

            # Check if it's a bundle (zip)
            if (filename and filename.startswith('bundle_') and
                    filename.endswith('.zip')):
                # Extract bundle
                os.makedirs(output_dir, exist_ok=True)
                extracted = extract_bundle(result['data'], output_dir)
                result['extracted_files'] = extracted
                result['is_bundle'] = True
                result['saved_to'] = output_dir
            else:
                # Save single file
                if os.path.exists(output_path):
                    base, ext = os.path.splitext(filename)
                    counter = 1
                    while os.path.exists(output_path):
                        output_path = os.path.join(
                            output_dir, f"{base}_{counter}{ext}"
                        )
                        counter += 1

                os.makedirs(output_dir, exist_ok=True)
                with open(output_path, 'wb') as f:
                    f.write(result['data'])
                result['saved_to'] = output_path

        return result

    # ── Analysis ─────────────────────────────────────────────

    def analyze(self, audio_path):
        """Analyze audio file for steganography capacity."""
        wav_path = self._ensure_wav(audio_path)
        info = get_audio_info(wav_path)

        # Add format info
        fmt = get_audio_format(audio_path)
        info['original_format'] = fmt

        capacities = {}

        try:
            lsb1 = LSBSteganography(1).calculate_capacity(wav_path)
            lsb2 = LSBSteganography(2).calculate_capacity(wav_path)
            lsb4 = LSBSteganography(4).calculate_capacity(wav_path)
            capacities['lsb'] = {
                '1_bit': lsb1, '2_bit': lsb2, '4_bit': lsb4,
            }
        except Exception as e:
            capacities['lsb'] = {'error': str(e)}

        try:
            phase = PhaseCodingSteganography().calculate_capacity(wav_path)
            capacities['phase'] = phase
        except Exception as e:
            capacities['phase'] = {'error': str(e)}

        try:
            echo = EchoHidingSteganography().calculate_capacity(wav_path)
            capacities['echo'] = echo
        except Exception as e:
            capacities['echo'] = {'error': str(e)}

        try:
            spread = SpreadSpectrumSteganography().calculate_capacity(wav_path)
            capacities['spread'] = spread
        except Exception as e:
            capacities['spread'] = {'error': str(e)}

        return {
            'audio_info': info,
            'capacities': capacities,
        }

    # ── Steganalysis Detection ───────────────────────────────

    def detect(self, audio_path):
        """Detect if an audio file contains hidden steganographic data.

        Uses chi-square analysis and LSB statistical tests.

        Args:
            audio_path: Path to audio file to analyze

        Returns:
            dict with detection results
        """
        wav_path = self._ensure_wav(audio_path)
        result = detect_lsb_steganography(wav_path)
        result['audio_info'] = get_audio_info(wav_path)
        return result

    # ── Internal Methods ─────────────────────────────────────

    def _encode(self, audio_path, data, output_path,
                password=None, cipher='aes-gcm', compress=True,
                is_file=False, filename=None):
        """Internal encode method with full options."""
        # Ensure WAV format
        wav_path = self._ensure_wav(audio_path)

        # Encrypt if password provided
        encrypted = False
        cipher_name = None
        if password:
            cipher_id = CryptoManager.get_cipher_id(cipher)
            data = CryptoManager.encrypt(data, password, cipher=cipher_id)
            encrypted = True
            cipher_name = CryptoManager.get_cipher_name(cipher_id)

        result = self.engine.encode(
            audio_path=wav_path,
            data=data,
            output_path=output_path,
            encrypted=encrypted,
            is_file=is_file,
            filename=filename,
            compress=compress,
        )

        if cipher_name:
            result['cipher'] = cipher_name

        return result

    # ── Static Helpers ───────────────────────────────────────

    @staticmethod
    def generate_test_audio(filepath, duration=5.0, **kwargs):
        """Generate a test WAV file."""
        return generate_test_wav(filepath, duration=duration, **kwargs)

    @staticmethod
    def list_techniques():
        """List available steganography techniques."""
        return {
            'lsb': {
                'name': 'LSB (Least Significant Bit)',
                'description': 'Replaces least significant bits of audio samples. '
                               'Highest capacity, computationally simple.',
                'capacity': 'High',
                'quality': 'Good (1-2 bits), Moderate (3-4 bits)',
                'robustness': 'Low (fragile to compression/conversion)',
            },
            'phase': {
                'name': 'Phase Coding',
                'description': 'Modifies phase components of audio frequency spectrum. '
                               'More robust against signal processing.',
                'capacity': 'Medium',
                'quality': 'Very Good',
                'robustness': 'Medium',
            },
            'echo': {
                'name': 'Echo Hiding',
                'description': 'Adds controlled echoes with specific delays. '
                               'Most acoustically transparent technique.',
                'capacity': 'Low',
                'quality': 'Excellent',
                'robustness': 'Medium',
            },
            'spread': {
                'name': 'Spread Spectrum (DSSS)',
                'description': 'Spreads data across audio using pseudo-random noise. '
                               'Most robust against attacks and signal processing.',
                'capacity': 'Low',
                'quality': 'Excellent',
                'robustness': 'High',
            },
        }

    @staticmethod
    def list_ciphers():
        """List available encryption algorithms."""
        return CryptoManager.list_ciphers()

    @staticmethod
    def supported_formats():
        """List supported audio formats."""
        return sorted(SUPPORTED_AUDIO_FORMATS)
