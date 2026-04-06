"""
LSB (Least Significant Bit) Audio Steganography.

The most common and highest-capacity audio steganography technique.
Replaces the least significant bits of audio samples with data bits.

Capacity (16-bit audio, 44.1kHz stereo, 1 minute):
  - 1 bit/sample: ~661 KB
  - 2 bits/sample: ~1.3 MB
  - 4 bits/sample: ~2.6 MB
"""

import numpy as np
from .utils import (
    read_wav, write_wav, build_header, parse_header,
    data_to_bits, bits_to_data, compute_hash, verify_hash,
    compress_data, decompress_data, snr_db,
    TECHNIQUE_LSB
)


class LSBSteganography:
    """LSB audio steganography implementation.

    Supports 1-4 bits per sample depth for capacity/quality tradeoff.
    """

    def __init__(self, bits_per_sample=1):
        """Initialize LSB steganography.

        Args:
            bits_per_sample: Number of LSBs to use per sample (1-4).
                1 = Best quality, lowest capacity
                4 = Lowest quality, highest capacity
        """
        if not 1 <= bits_per_sample <= 4:
            raise ValueError("bits_per_sample must be between 1 and 4")
        self.bits_per_sample = bits_per_sample

    def calculate_capacity(self, audio_path):
        """Calculate maximum data capacity in bytes.

        Args:
            audio_path: Path to WAV file

        Returns:
            dict with capacity information
        """
        params, samples, dtype = read_wav(audio_path)

        total_samples = len(samples)
        capacity_bits = total_samples * self.bits_per_sample
        # Reserve space for maximum header (44 + 256 bytes for filename)
        header_overhead = 300
        capacity_bytes = max(0, capacity_bits // 8 - header_overhead)

        return {
            'total_samples': total_samples,
            'bits_per_sample': self.bits_per_sample,
            'capacity_bits': capacity_bits,
            'capacity_bytes': capacity_bytes,
            'capacity_human': self._format_size(capacity_bytes),
            'duration_seconds': params.nframes / params.framerate,
            'sample_rate': params.framerate,
            'channels': params.nchannels,
            'sample_width_bits': params.sampwidth * 8,
        }

    def encode(self, audio_path, data, output_path,
               encrypted=False, is_file=False, filename=None,
               compress=False):
        """Encode data into audio file using LSB technique.

        Args:
            audio_path: Path to carrier WAV file
            data: bytes to hide
            output_path: Path for output WAV file
            encrypted: Whether data is already encrypted
            is_file: Whether data represents a file
            filename: Original filename (if is_file)
            compress: Whether to compress data before embedding

        Returns:
            dict with encoding results
        """
        # Read audio
        params, samples, dtype = read_wav(audio_path)
        original_samples = samples.copy()

        # Optionally compress
        payload_data = data
        if compress:
            payload_data = compress_data(data)

        # Build flags
        flags = 0
        if encrypted:
            flags |= 0x01
        if compress:
            flags |= 0x02
        if is_file:
            flags |= 0x04

        # Build header
        data_hash = compute_hash(payload_data)
        header = build_header(
            technique_id=TECHNIQUE_LSB,
            bits_per_sample=self.bits_per_sample,
            flags=flags,
            data_length=len(payload_data),
            data_hash=data_hash,
            filename=filename,
        )

        # Full payload = header + data
        payload = header + payload_data

        # Check capacity
        capacity_bits = len(samples) * self.bits_per_sample
        needed_bits = len(payload) * 8

        if needed_bits > capacity_bits:
            raise ValueError(
                f"Data too large! Need {self._format_size(len(payload))}, "
                f"but capacity is {self._format_size(capacity_bits // 8)}. "
                f"Try increasing bits_per_sample or using a longer audio file."
            )

        # Embed data using LSB
        modified_samples = self._embed(samples, payload)

        # Write output
        write_wav(output_path, params, modified_samples)

        # Calculate quality metrics
        quality_snr = snr_db(original_samples, modified_samples)

        return {
            'technique': 'LSB',
            'bits_per_sample': self.bits_per_sample,
            'original_data_size': len(data),
            'payload_size': len(payload),
            'compressed': compress,
            'compressed_size': len(payload_data) if compress else None,
            'compression_ratio': len(data) / len(payload_data) if compress and len(payload_data) > 0 else None,
            'capacity_used_percent': round(needed_bits / capacity_bits * 100, 2),
            'snr_db': round(quality_snr, 2),
            'output_path': output_path,
            'encrypted': encrypted,
        }

    def decode(self, audio_path):
        """Decode hidden data from audio file.

        Args:
            audio_path: Path to WAV file with hidden data

        Returns:
            dict with decoded data and metadata
        """
        params, samples, dtype = read_wav(audio_path)

        # Extract all bits
        raw_bytes = self._extract(samples)

        # Parse header
        header_info = parse_header(raw_bytes)

        # Update bits_per_sample from header
        if header_info['bits_per_sample'] != self.bits_per_sample:
            # Re-extract with correct bits_per_sample
            self.bits_per_sample = header_info['bits_per_sample']
            raw_bytes = self._extract(samples)
            header_info = parse_header(raw_bytes)

        # Extract data
        data_start = header_info['header_size']
        data_end = data_start + header_info['data_length']

        if data_end > len(raw_bytes):
            raise ValueError(
                "Data extraction failed. File may be corrupted or "
                "wrong technique/parameters used."
            )

        extracted_data = raw_bytes[data_start:data_end]

        # Verify hash
        if not verify_hash(extracted_data, header_info['data_hash']):
            raise ValueError(
                "Data integrity check FAILED! "
                "The hidden data may be corrupted."
            )

        # Decompress if needed
        if header_info['compressed']:
            extracted_data = decompress_data(extracted_data)

        return {
            'technique': 'LSB',
            'technique_name': header_info['technique_name'],
            'version': header_info['version'],
            'bits_per_sample': header_info['bits_per_sample'],
            'encrypted': header_info['encrypted'],
            'compressed': header_info['compressed'],
            'is_file': header_info['is_file'],
            'filename': header_info['filename'],
            'data': extracted_data,
            'data_size': len(extracted_data),
            'hash_verified': True,
        }

    def _embed(self, samples, data):
        """Embed data into audio samples using LSB replacement.

        Args:
            samples: numpy array of audio samples
            data: bytes to embed

        Returns:
            Modified samples array
        """
        # Convert data to bits
        bits = data_to_bits(data)
        n_bits = len(bits)

        # Pad bits to be divisible by bits_per_sample
        remainder = n_bits % self.bits_per_sample
        if remainder != 0:
            padding = self.bits_per_sample - remainder
            bits = np.append(bits, np.zeros(padding, dtype=np.uint8))

        n_samples_needed = len(bits) // self.bits_per_sample

        # Create LSB mask to clear lower bits
        if samples.dtype == np.int16:
            clear_mask = np.int16(~((1 << self.bits_per_sample) - 1))
        elif samples.dtype == np.uint8:
            clear_mask = np.uint8(~((1 << self.bits_per_sample) - 1))
        elif samples.dtype == np.int32:
            clear_mask = np.int32(~((1 << self.bits_per_sample) - 1))
        else:
            clear_mask = ~((1 << self.bits_per_sample) - 1)

        # Embed bits
        for i in range(n_samples_needed):
            bit_slice = bits[i * self.bits_per_sample:(i + 1) * self.bits_per_sample]
            # Convert bit group to integer value
            value = 0
            for b in bit_slice:
                value = (value << 1) | int(b)

            # Clear LSBs and set new value
            samples[i] = (samples[i] & clear_mask) | samples.dtype.type(value)

        return samples

    def _extract(self, samples):
        """Extract data bits from audio samples.

        Args:
            samples: numpy array of audio samples

        Returns:
            bytes of extracted data
        """
        mask = (1 << self.bits_per_sample) - 1
        bits = []

        for sample in samples:
            value = int(sample) & mask
            for j in range(self.bits_per_sample - 1, -1, -1):
                bits.append((value >> j) & 1)

        bits_array = np.array(bits, dtype=np.uint8)
        return bits_to_data(bits_array)

    @staticmethod
    def _format_size(size_bytes):
        """Format bytes to human-readable string."""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024
        return f"{size_bytes:.1f} TB"
