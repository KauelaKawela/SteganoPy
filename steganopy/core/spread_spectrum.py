"""
Spread Spectrum (DSSS) Audio Steganography.

Direct Sequence Spread Spectrum embeds data by spreading each bit
across many audio samples using a pseudo-random noise sequence.
The spread signal is added to the audio at low amplitude.

Advantages:
  - Very robust against noise and signal processing
  - Difficult to detect (signal below noise floor)
  - Good for hostile environments

Extraction:
  - Correlate with the same PN sequence to recover bits
  - Requires the same seed/key used for encoding
"""

import numpy as np
from .utils import (
    read_wav, write_wav, build_header, parse_header,
    data_to_bits, bits_to_data, compute_hash, verify_hash,
    compress_data, decompress_data, snr_db,
    TECHNIQUE_SPREAD
)


class SpreadSpectrumSteganography:
    """Direct Sequence Spread Spectrum (DSSS) audio steganography."""

    def __init__(self, chip_rate=64, amplitude=0.02, seed=42):
        """Initialize spread spectrum steganography.

        Args:
            chip_rate: Number of chips (samples) per data bit.
                Higher = more robust but lower capacity.
                Default: 64 chips per bit.
            amplitude: Spread signal amplitude relative to audio.
                Lower = less audible but harder to extract.
                Default: 0.02 (2% of max amplitude)
            seed: Random seed for PN sequence generation.
                Must be the same for encoding and decoding.
        """
        if chip_rate < 8:
            raise ValueError("chip_rate must be at least 8")
        if not 0 < amplitude < 1:
            raise ValueError("amplitude must be between 0 and 1")

        self.chip_rate = chip_rate
        self.amplitude = amplitude
        self.seed = seed

    def _generate_pn_sequence(self, length):
        """Generate pseudo-random noise sequence for spreading."""
        rng = np.random.RandomState(self.seed)
        # Generate ±1 sequence
        return rng.choice([-1.0, 1.0], size=length)

    def calculate_capacity(self, audio_path):
        """Calculate data capacity for spread spectrum."""
        params, samples, dtype = read_wav(audio_path)

        if params.nchannels == 2:
            n_samples = len(samples) // 2
        else:
            n_samples = len(samples)

        capacity_bits = n_samples // self.chip_rate
        header_overhead = 300
        capacity_bytes = max(0, capacity_bits // 8 - header_overhead)

        return {
            'total_samples': n_samples,
            'chip_rate': self.chip_rate,
            'capacity_bits': capacity_bits,
            'capacity_bytes': capacity_bytes,
            'capacity_human': self._format_size(capacity_bytes),
            'duration_seconds': params.nframes / params.framerate,
            'sample_rate': params.framerate,
            'channels': params.nchannels,
            'amplitude': self.amplitude,
        }

    def encode(self, audio_path, data, output_path,
               encrypted=False, is_file=False, filename=None,
               compress=False):
        """Encode data using spread spectrum technique."""
        params, samples, dtype = read_wav(audio_path)
        original_samples = samples.copy()

        # Work with mono float
        is_stereo = params.nchannels == 2
        if is_stereo:
            channel = samples[0::2].astype(np.float64)
        else:
            channel = samples.astype(np.float64)

        # Prepare data
        payload_data = data
        if compress:
            payload_data = compress_data(data)

        flags = 0
        if encrypted:
            flags |= 0x01
        if compress:
            flags |= 0x02
        if is_file:
            flags |= 0x04

        data_hash = compute_hash(payload_data)
        header = build_header(
            technique_id=TECHNIQUE_SPREAD,
            bits_per_sample=0,
            flags=flags,
            data_length=len(payload_data),
            data_hash=data_hash,
            filename=filename,
        )

        payload = header + payload_data
        bits = data_to_bits(payload)
        n_bits = len(bits)

        # Check capacity
        max_bits = len(channel) // self.chip_rate
        if n_bits > max_bits:
            raise ValueError(
                f"Data too large! Need {n_bits} bits, "
                f"capacity is {max_bits} bits ({self._format_size(max_bits // 8)}). "
                f"Try a longer audio file or lower chip_rate."
            )

        # Generate PN sequence for all bits
        pn_length = n_bits * self.chip_rate
        pn = self._generate_pn_sequence(pn_length)

        # Calculate amplitude scaling
        audio_max = max(abs(channel.max()), abs(channel.min()), 1.0)
        spread_amplitude = self.amplitude * audio_max

        # Spread and embed each bit
        spread_signal = np.zeros(len(channel))
        for i in range(n_bits):
            start = i * self.chip_rate
            end = start + self.chip_rate
            # Map bit: 0 → -1, 1 → +1
            bit_value = 2.0 * bits[i] - 1.0
            chip_seq = pn[start:end]
            spread_signal[start:end] = bit_value * chip_seq * spread_amplitude

        # Add spread signal to audio
        new_channel = channel + spread_signal

        # Clip and convert
        if dtype == np.int16:
            new_channel = np.clip(new_channel, -32768, 32767).astype(np.int16)
        elif dtype == np.uint8:
            new_channel = np.clip(new_channel, 0, 255).astype(np.uint8)
        elif dtype == np.int32:
            new_channel = np.clip(new_channel, -2147483648, 2147483647).astype(np.int32)

        # Reconstruct audio
        if is_stereo:
            output_samples = samples.copy()
            output_samples[0::2] = new_channel[:len(samples[0::2])]
        else:
            output_samples = new_channel

        write_wav(output_path, params, output_samples)

        quality_snr = snr_db(original_samples, output_samples)

        return {
            'technique': 'Spread Spectrum',
            'chip_rate': self.chip_rate,
            'amplitude': self.amplitude,
            'original_data_size': len(data),
            'payload_size': len(payload),
            'compressed': compress,
            'capacity_used_percent': round(n_bits / max_bits * 100, 2),
            'snr_db': round(quality_snr, 2),
            'output_path': output_path,
            'encrypted': encrypted,
        }

    def decode(self, audio_path):
        """Decode hidden data from spread-spectrum audio."""
        params, samples, dtype = read_wav(audio_path)

        # Work with mono float
        if params.nchannels == 2:
            channel = samples[0::2].astype(np.float64)
        else:
            channel = samples.astype(np.float64)

        max_bits = len(channel) // self.chip_rate

        # Generate same PN sequence
        pn_length = max_bits * self.chip_rate
        pn = self._generate_pn_sequence(pn_length)

        # Extract bits by correlation
        bits = []
        for i in range(max_bits):
            start = i * self.chip_rate
            end = start + self.chip_rate
            segment = channel[start:end]
            chip_seq = pn[start:end]

            # Correlate: positive correlation = 1, negative = 0
            correlation = np.dot(segment, chip_seq)
            bits.append(1 if correlation > 0 else 0)

        bits_array = np.array(bits, dtype=np.uint8)
        raw_bytes = bits_to_data(bits_array)

        # Parse header
        header_info = parse_header(raw_bytes)

        # Extract data
        data_start = header_info['header_size']
        data_end = data_start + header_info['data_length']

        if data_end > len(raw_bytes):
            raise ValueError("Data extraction failed. Audio may be corrupted.")

        extracted_data = raw_bytes[data_start:data_end]

        # Verify hash
        if not verify_hash(extracted_data, header_info['data_hash']):
            raise ValueError("Data integrity check FAILED!")

        # Decompress if needed
        if header_info['compressed']:
            extracted_data = decompress_data(extracted_data)

        return {
            'technique': 'Spread Spectrum',
            'technique_name': header_info['technique_name'],
            'version': header_info['version'],
            'encrypted': header_info['encrypted'],
            'compressed': header_info['compressed'],
            'is_file': header_info['is_file'],
            'filename': header_info['filename'],
            'data': extracted_data,
            'data_size': len(extracted_data),
            'hash_verified': True,
        }

    @staticmethod
    def _format_size(size_bytes):
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024
        return f"{size_bytes:.1f} TB"
