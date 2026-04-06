"""
Echo Hiding Audio Steganography.

Embeds data by adding controlled echoes to audio segments.
For each bit of data, an echo with a specific delay is added:
  - Bit 0: echo with delay d0
  - Bit 1: echo with delay d1

Detection uses cepstrum analysis to determine which delay is present.
This technique is the most acoustically transparent but has the
lowest capacity.
"""

import numpy as np
from .utils import (
    read_wav, write_wav, build_header, parse_header,
    data_to_bits, bits_to_data, compute_hash, verify_hash,
    compress_data, decompress_data, snr_db,
    TECHNIQUE_ECHO
)


class EchoHidingSteganography:
    """Echo hiding audio steganography implementation."""

    def __init__(self, d0=150, d1=200, decay=0.5, segment_size=8192):
        """Initialize echo hiding steganography.

        Args:
            d0: Echo delay for bit 0 (in samples). Default: 150
            d1: Echo delay for bit 1 (in samples). Default: 200
            decay: Echo decay rate (0-1). Lower = more subtle. Default: 0.5
            segment_size: Size of each audio segment. Default: 8192
        """
        if d0 >= d1:
            raise ValueError("d0 must be less than d1")
        if not 0 < decay < 1:
            raise ValueError("decay must be between 0 and 1")
        if segment_size < max(d0, d1) * 4:
            raise ValueError("segment_size must be at least 4x the max delay")

        self.d0 = d0
        self.d1 = d1
        self.decay = decay
        self.segment_size = segment_size

    def calculate_capacity(self, audio_path):
        """Calculate data capacity for echo hiding."""
        params, samples, dtype = read_wav(audio_path)

        if params.nchannels == 2:
            channel_samples = len(samples) // 2
        else:
            channel_samples = len(samples)

        n_segments = channel_samples // self.segment_size
        # Each segment encodes 1 bit
        capacity_bits = n_segments
        header_overhead = 300
        capacity_bytes = max(0, capacity_bits // 8 - header_overhead)

        return {
            'total_samples': channel_samples,
            'segment_size': self.segment_size,
            'n_segments': n_segments,
            'capacity_bits': capacity_bits,
            'capacity_bytes': capacity_bytes,
            'capacity_human': self._format_size(capacity_bytes),
            'duration_seconds': params.nframes / params.framerate,
            'sample_rate': params.framerate,
            'channels': params.nchannels,
            'd0': self.d0,
            'd1': self.d1,
            'decay': self.decay,
        }

    def encode(self, audio_path, data, output_path,
               encrypted=False, is_file=False, filename=None,
               compress=False):
        """Encode data using echo hiding technique."""
        params, samples, dtype = read_wav(audio_path)
        original_samples = samples.copy()

        # Work with mono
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
            technique_id=TECHNIQUE_ECHO,
            bits_per_sample=0,
            flags=flags,
            data_length=len(payload_data),
            data_hash=data_hash,
            filename=filename,
        )

        payload = header + payload_data
        bits = data_to_bits(payload)

        # Calculate segments
        n_segments = len(channel) // self.segment_size

        if len(bits) > n_segments:
            raise ValueError(
                f"Data too large! Need {len(bits)} segments, "
                f"have {n_segments} segments. "
                f"Try a longer audio file or smaller segment_size."
            )

        # Create echo kernels
        kernel_0 = np.zeros(self.d0 + 1)
        kernel_0[0] = 1.0
        kernel_0[self.d0] = self.decay

        kernel_1 = np.zeros(self.d1 + 1)
        kernel_1[0] = 1.0
        kernel_1[self.d1] = self.decay

        # Apply echo to each segment
        new_channel = channel.copy()

        for i in range(len(bits)):
            start = i * self.segment_size
            end = start + self.segment_size
            segment = channel[start:end]

            if bits[i] == 0:
                echoed = np.convolve(segment, kernel_0, mode='full')[:self.segment_size]
            else:
                echoed = np.convolve(segment, kernel_1, mode='full')[:self.segment_size]

            # Apply mixer window for smooth transitions
            mixer = self._create_mixer_window(self.segment_size)
            new_channel[start:end] = segment * (1 - mixer) + echoed * mixer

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
            'technique': 'Echo Hiding',
            'd0': self.d0,
            'd1': self.d1,
            'decay': self.decay,
            'segment_size': self.segment_size,
            'n_segments_used': len(bits),
            'n_segments_total': n_segments,
            'original_data_size': len(data),
            'payload_size': len(payload),
            'compressed': compress,
            'capacity_used_percent': round(len(bits) / n_segments * 100, 2),
            'snr_db': round(quality_snr, 2),
            'output_path': output_path,
            'encrypted': encrypted,
        }

    def decode(self, audio_path):
        """Decode hidden data from echo-coded audio."""
        params, samples, dtype = read_wav(audio_path)

        # Work with mono
        if params.nchannels == 2:
            channel = samples[0::2].astype(np.float64)
        else:
            channel = samples.astype(np.float64)

        n_segments = len(channel) // self.segment_size

        # Extract bits using cepstrum analysis
        bits = []
        for i in range(n_segments):
            start = i * self.segment_size
            end = start + self.segment_size
            segment = channel[start:end]

            # Compute cepstrum
            cepstrum = self._compute_cepstrum(segment)

            # Check for echo at d0 and d1
            # Use a small window around the expected delay
            window = 5
            d0_start = max(0, self.d0 - window)
            d0_end = min(len(cepstrum), self.d0 + window + 1)
            d1_start = max(0, self.d1 - window)
            d1_end = min(len(cepstrum), self.d1 + window + 1)

            peak_d0 = np.max(np.abs(cepstrum[d0_start:d0_end])) if d0_end > d0_start else 0
            peak_d1 = np.max(np.abs(cepstrum[d1_start:d1_end])) if d1_end > d1_start else 0

            bits.append(1 if peak_d1 > peak_d0 else 0)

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
            'technique': 'Echo Hiding',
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

    def _compute_cepstrum(self, segment):
        """Compute the real cepstrum of a segment."""
        # Add small value to avoid log(0)
        spectrum = np.abs(np.fft.fft(segment)) + 1e-10
        log_spectrum = np.log(spectrum)
        cepstrum = np.real(np.fft.ifft(log_spectrum))
        return cepstrum

    def _create_mixer_window(self, size):
        """Create a smooth mixer window for crossfading segments."""
        # Raised cosine window
        window = np.ones(size)
        fade_len = min(size // 8, 256)
        fade_in = 0.5 * (1 - np.cos(np.pi * np.arange(fade_len) / fade_len))
        fade_out = 0.5 * (1 + np.cos(np.pi * np.arange(fade_len) / fade_len))
        window[:fade_len] = fade_in
        window[-fade_len:] = fade_out
        return window

    @staticmethod
    def _format_size(size_bytes):
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024
        return f"{size_bytes:.1f} TB"
