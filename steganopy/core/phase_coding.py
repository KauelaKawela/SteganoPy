"""
Phase Coding Audio Steganography.

Encodes data by modifying the phase components of audio segments.
More robust against compression and signal processing than LSB,
but has lower data capacity.

Technique:
  1. Divide audio into segments
  2. Apply DFT to each segment
  3. Encode data bits in the phase of the first segment
  4. Propagate phase differences to subsequent segments
  5. Apply inverse DFT to reconstruct audio
"""

import numpy as np
from .utils import (
    read_wav, write_wav, build_header, parse_header,
    data_to_bits, bits_to_data, compute_hash, verify_hash,
    compress_data, decompress_data, snr_db,
    TECHNIQUE_PHASE
)


class PhaseCodingSteganography:
    """Phase coding audio steganography implementation."""

    def __init__(self, segment_size=256):
        """Initialize phase coding steganography.

        Args:
            segment_size: Size of each audio segment for DFT.
                Larger = more frequency resolution, fewer data bits.
                Must be power of 2 for FFT efficiency.
        """
        if segment_size < 64 or (segment_size & (segment_size - 1)) != 0:
            raise ValueError("segment_size must be a power of 2 and >= 64")
        self.segment_size = segment_size

    def calculate_capacity(self, audio_path):
        """Calculate data capacity for phase coding."""
        params, samples, dtype = read_wav(audio_path)

        # For stereo, use only one channel for capacity calculation
        if params.nchannels == 2:
            channel_samples = samples[::2]
        else:
            channel_samples = samples

        n_segments = len(channel_samples) // self.segment_size
        # Each segment can encode segment_size/2 bits (half the frequency bins)
        # But we only use the first segment for encoding
        # Actually, we can encode segment_size//2 bits per segment
        # But for robustness, we use fewer bins
        usable_bins = self.segment_size // 2 - 1  # Exclude DC and Nyquist
        capacity_bits = usable_bins  # bits from first segment
        # With multi-segment encoding: n_segments * usable_bins
        # But phase propagation limits us to first segment
        # For practical implementation, we use all segments
        capacity_bits = n_segments * usable_bins

        header_overhead = 300
        capacity_bytes = max(0, capacity_bits // 8 - header_overhead)

        return {
            'total_samples': len(channel_samples),
            'segment_size': self.segment_size,
            'n_segments': n_segments,
            'usable_bins_per_segment': usable_bins,
            'capacity_bits': capacity_bits,
            'capacity_bytes': capacity_bytes,
            'capacity_human': self._format_size(capacity_bytes),
            'duration_seconds': params.nframes / params.framerate,
            'sample_rate': params.framerate,
            'channels': params.nchannels,
        }

    def encode(self, audio_path, data, output_path,
               encrypted=False, is_file=False, filename=None,
               compress=False):
        """Encode data using phase coding technique."""
        params, samples, dtype = read_wav(audio_path)
        original_samples = samples.copy()

        # Work with mono for phase coding
        is_stereo = params.nchannels == 2
        if is_stereo:
            left = samples[0::2].astype(np.float64)
            right = samples[1::2].astype(np.float64)
            channel = left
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
            technique_id=TECHNIQUE_PHASE,
            bits_per_sample=0,  # Not applicable for phase coding
            flags=flags,
            data_length=len(payload_data),
            data_hash=data_hash,
            filename=filename,
        )

        payload = header + payload_data
        bits = data_to_bits(payload)

        # Divide into segments
        n_segments = len(channel) // self.segment_size
        if n_segments == 0:
            raise ValueError("Audio too short for phase coding")

        usable_bins = self.segment_size // 2 - 1
        max_bits = n_segments * usable_bins

        if len(bits) > max_bits:
            raise ValueError(
                f"Data too large! Need {len(bits)} bits, "
                f"capacity is {max_bits} bits ({self._format_size(max_bits // 8)}). "
                f"Try a longer audio file or smaller data."
            )

        # Pad bits
        padded_bits = np.zeros(max_bits, dtype=np.float64)
        padded_bits[:len(bits)] = bits

        # Reshape for segment processing
        bit_segments = padded_bits.reshape(n_segments, usable_bins)

        # Process segments
        segments = channel[:n_segments * self.segment_size].reshape(
            n_segments, self.segment_size
        )

        # Compute DFT of all segments
        dft = np.fft.fft(segments, axis=1)
        magnitudes = np.abs(dft)
        phases = np.angle(dft)

        # Store original phase differences between consecutive segments
        phase_diffs = np.diff(phases, axis=0)

        # Encode data in the phase of frequency bins
        # Map bits: 0 -> -π/2, 1 -> π/2
        new_phases = np.copy(phases)

        for seg_idx in range(n_segments):
            for bin_idx in range(usable_bins):
                bit_val = bit_segments[seg_idx, bin_idx]
                if bit_val == 1:
                    new_phases[seg_idx, bin_idx + 1] = np.pi / 2
                else:
                    new_phases[seg_idx, bin_idx + 1] = -np.pi / 2

                # Mirror for conjugate symmetry
                mirror_idx = self.segment_size - (bin_idx + 1)
                if mirror_idx != bin_idx + 1:
                    new_phases[seg_idx, mirror_idx] = -new_phases[seg_idx, bin_idx + 1]

        # Reconstruct DFT with new phases
        new_dft = magnitudes * np.exp(1j * new_phases)

        # Inverse DFT
        new_segments = np.real(np.fft.ifft(new_dft, axis=1))

        # Reconstruct channel
        new_channel = channel.copy()
        new_channel[:n_segments * self.segment_size] = new_segments.flatten()

        # Clip and convert back
        if dtype == np.int16:
            new_channel = np.clip(new_channel, -32768, 32767).astype(np.int16)
        elif dtype == np.uint8:
            new_channel = np.clip(new_channel, 0, 255).astype(np.uint8)
        elif dtype == np.int32:
            new_channel = np.clip(new_channel, -2147483648, 2147483647).astype(np.int32)

        # Reconstruct stereo if needed
        if is_stereo:
            output_samples = samples.copy()
            output_samples[0::2] = new_channel[:len(left)]
        else:
            output_samples = new_channel

        write_wav(output_path, params, output_samples)

        quality_snr = snr_db(original_samples, output_samples)

        return {
            'technique': 'Phase Coding',
            'segment_size': self.segment_size,
            'n_segments': n_segments,
            'original_data_size': len(data),
            'payload_size': len(payload),
            'compressed': compress,
            'capacity_used_percent': round(len(bits) / max_bits * 100, 2),
            'snr_db': round(quality_snr, 2),
            'output_path': output_path,
            'encrypted': encrypted,
        }

    def decode(self, audio_path):
        """Decode hidden data from phase-coded audio."""
        params, samples, dtype = read_wav(audio_path)

        # Work with mono
        if params.nchannels == 2:
            channel = samples[0::2].astype(np.float64)
        else:
            channel = samples.astype(np.float64)

        # Divide into segments
        n_segments = len(channel) // self.segment_size
        if n_segments == 0:
            raise ValueError("Audio too short for phase coding")

        usable_bins = self.segment_size // 2 - 1

        segments = channel[:n_segments * self.segment_size].reshape(
            n_segments, self.segment_size
        )

        # Compute DFT
        dft = np.fft.fft(segments, axis=1)
        phases = np.angle(dft)

        # Extract bits from phases
        bits = []
        for seg_idx in range(n_segments):
            for bin_idx in range(usable_bins):
                phase = phases[seg_idx, bin_idx + 1]
                # Decode: positive phase -> 1, negative -> 0
                bits.append(1 if phase >= 0 else 0)

        bits_array = np.array(bits, dtype=np.uint8)
        raw_bytes = bits_to_data(bits_array)

        # Parse header
        header_info = parse_header(raw_bytes)

        # Extract data
        data_start = header_info['header_size']
        data_end = data_start + header_info['data_length']

        if data_end > len(raw_bytes):
            raise ValueError(
                "Data extraction failed. Audio may be corrupted."
            )

        extracted_data = raw_bytes[data_start:data_end]

        # Verify hash
        if not verify_hash(extracted_data, header_info['data_hash']):
            raise ValueError("Data integrity check FAILED!")

        # Decompress if needed
        if header_info['compressed']:
            extracted_data = decompress_data(extracted_data)

        return {
            'technique': 'Phase Coding',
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
