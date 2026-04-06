"""
SteganoPy CLI v2 - Enhanced terminal interface.

New commands:
  detect    - Steganalysis detection
  convert   - Audio format conversion
  ciphers   - List encryption algorithms
  bundle    - Encode multiple files

Enhanced options:
  --cipher  - Choose encryption algorithm
  --technique spread  - Spread spectrum support
"""

import os
import sys
import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box
from rich.text import Text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from steganopy.core.engine import SteganographyEngine
from steganopy.core.crypto import CIPHER_NAMES, CryptoManager
from steganopy.core.utils import format_size, format_duration

console = Console()

BANNER = r"""
[bold cyan]
  ____  _                                 ____        
 / ___|| |_ ___  __ _  __ _ _ __   ___  |  _ \ _   _ 
 \___ \| __/ _ \/ _` |/ _` | '_ \ / _ \ | |_) | | | |
  ___) | ||  __/ (_| | (_| | | | | (_) ||  __/| |_| |
 |____/ \__\___|\__, |\__,_|_| |_|\___/ |_|    \__, |
                |___/                           |___/ 
[/bold cyan]
[dim]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/dim]
[bold white]  Audio Steganography Toolkit v2.0[/bold white]
[dim]  Sesle Veri Gizleme • LSB • Phase • Echo • Spread[/dim]
[dim]  6 Cipher • Multi-Format • Steganalysis Detection[/dim]
[dim]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/dim]
"""


def print_banner():
    console.print(BANNER)


def print_success(message):
    console.print(f"\n[bold green]✓[/bold green] {message}")


def print_error(message):
    console.print(f"\n[bold red]✗ HATA:[/bold red] {message}")


def print_warning(message):
    console.print(f"\n[bold yellow]⚠[/bold yellow] {message}")


def print_info(message):
    console.print(f"\n[bold blue]ℹ[/bold blue] {message}")


@click.group()
@click.version_option(version='2.0.0', prog_name='SteganoPy')
def cli():
    """SteganoPy v2 - Ses Dosyalarında Veri Gizleme Aracı

    Audio steganography toolkit with 4 techniques, 6 ciphers,
    multi-format support, and steganalysis detection.
    """
    pass


@cli.command()
@click.option('-a', '--audio', required=True, type=click.Path(exists=True),
              help='Carrier audio file (WAV, MP3, FLAC, OGG, M4A, etc.)')
@click.option('-o', '--output', required=True, type=click.Path(),
              help='Output WAV file path')
@click.option('-m', '--message', default=None,
              help='Text message to hide')
@click.option('-f', '--file', 'secret_file', default=None,
              type=click.Path(exists=True),
              help='File to hide in audio')
@click.option('-t', '--technique', default='lsb',
              type=click.Choice(['lsb', 'phase', 'echo', 'spread']),
              help='Steganography technique (default: lsb)')
@click.option('-b', '--bits', default=1, type=click.IntRange(1, 4),
              help='LSB depth: bits per sample (1-4, default: 1)')
@click.option('-p', '--password', default=None,
              help='Encryption password')
@click.option('-c', '--cipher', default='aes-gcm',
              type=click.Choice(['aes-gcm', 'aes-cbc', 'chacha20', '3des',
                                 'blowfish', 'xor']),
              help='Encryption algorithm (default: aes-gcm)')
@click.option('--compress/--no-compress', default=True,
              help='Compress data before encoding (default: on)')
@click.option('--chip-rate', default=64, type=int,
              help='Chip rate for spread spectrum (default: 64)')
@click.option('--seed', default=42, type=int,
              help='Seed for spread spectrum PN sequence (default: 42)')
def encode(audio, output, message, secret_file, technique,
           bits, password, cipher, compress, chip_rate, seed):
    """Ses dosyasına veri gizle (Encode data into audio)."""
    print_banner()

    if not message and not secret_file:
        print_error("Please provide either --message or --file")
        sys.exit(1)

    if message and secret_file:
        print_error("Use either --message or --file, not both")
        sys.exit(1)

    kwargs = {}
    if technique == 'lsb':
        kwargs['bits_per_sample'] = bits
    elif technique == 'spread':
        kwargs['chip_rate'] = chip_rate
        kwargs['seed'] = seed

    try:
        engine = SteganographyEngine(technique=technique, **kwargs)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Encoding data...", total=None)

            if message:
                result = engine.encode_text(
                    audio, message, output,
                    password=password, cipher=cipher, compress=compress
                )
            else:
                result = engine.encode_file(
                    audio, secret_file, output,
                    password=password, cipher=cipher, compress=compress
                )

        _display_encode_result(result, audio, output, password is not None, cipher)

    except Exception as e:
        print_error(str(e))
        sys.exit(1)


@cli.command()
@click.option('-a', '--audio', required=True, type=click.Path(exists=True),
              help='Audio file(s) with hidden data')
@click.option('-o', '--output-dir', default=None, type=click.Path(),
              help='Directory to save extracted files')
@click.option('-p', '--password', default=None,
              help='Decryption password')
def decode(audio, output_dir, password):
    """Ses dosyasından gizli veriyi çıkar (Decode hidden data)."""
    print_banner()

    if output_dir and not os.path.exists(output_dir):
        os.makedirs(output_dir, exist_ok=True)

    try:
        engine = SteganographyEngine()

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Decoding data...", total=None)
            result = engine.decode(audio, password=password,
                                   output_dir=output_dir)

        _display_decode_result(result)

    except Exception as e:
        print_error(str(e))
        sys.exit(1)


@cli.command()
@click.option('-a', '--audio', required=True, type=click.Path(exists=True),
              help='Carrier audio file')
@click.option('-o', '--output', required=True, type=click.Path(),
              help='Output WAV file path')
@click.option('-f', '--files', multiple=True, required=True,
              type=click.Path(exists=True),
              help='Files to hide (use -f for each file)')
@click.option('-t', '--technique', default='lsb',
              type=click.Choice(['lsb', 'phase', 'echo', 'spread']),
              help='Technique (default: lsb)')
@click.option('-b', '--bits', default=2, type=click.IntRange(1, 4),
              help='LSB depth (default: 2 for multi-file)')
@click.option('-p', '--password', default=None, help='Encryption password')
@click.option('-c', '--cipher', default='aes-gcm',
              type=click.Choice(['aes-gcm', 'aes-cbc', 'chacha20', '3des',
                                 'blowfish', 'xor']),
              help='Cipher (default: aes-gcm)')
def bundle(audio, output, files, technique, bits, password, cipher):
    """Birden fazla dosyayı ses dosyasına gizle (Bundle & hide multiple files)."""
    print_banner()

    kwargs = {}
    if technique == 'lsb':
        kwargs['bits_per_sample'] = bits

    try:
        engine = SteganographyEngine(technique=technique, **kwargs)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task(
                f"[cyan]Bundling {len(files)} files...", total=None
            )
            result = engine.encode_files(
                audio, list(files), output,
                password=password, cipher=cipher
            )

        print_success(f"[bold]{len(files)} files[/bold] successfully hidden!")

        table = Table(
            title="[bold green]✓ Bundle Encoding Successful[/bold green]",
            box=box.ROUNDED, border_style="green",
        )
        table.add_column("Property", style="cyan")
        table.add_column("Value", style="white")
        table.add_row("Technique", str(result.get('technique', 'N/A')))
        table.add_row("Total Files", str(result.get('total_files', 'N/A')))
        table.add_row("Original Size", format_size(result['original_data_size']))
        table.add_row("Capacity Used", f"{result['capacity_used_percent']}%")
        table.add_row("SNR", f"{result.get('snr_db', 'N/A')} dB")
        table.add_row("Encrypted",
                      f"[green]{result.get('cipher', 'No')}[/green]" if password else "No")
        console.print(table)

        if result.get('bundled_files'):
            file_table = Table(
                title="[bold cyan]📦 Bundled Files[/bold cyan]",
                box=box.ROUNDED, border_style="cyan",
            )
            file_table.add_column("#", style="dim")
            file_table.add_column("Filename", style="white")
            file_table.add_column("Size", style="cyan")
            file_table.add_column("Type", style="dim")

            for i, fi in enumerate(result['bundled_files'], 1):
                file_table.add_row(
                    str(i),
                    fi['filename'],
                    format_size(fi['original_size']),
                    fi.get('mime_type', 'N/A'),
                )
            console.print(file_table)

    except Exception as e:
        print_error(str(e))
        sys.exit(1)


@cli.command()
@click.option('-a', '--audio', required=True, type=click.Path(exists=True),
              help='Audio file to analyze')
def analyze(audio):
    """Ses dosyasını analiz et (Analyze audio capacity)."""
    print_banner()

    try:
        engine = SteganographyEngine()
        result = engine.analyze(audio)
        _display_analysis(result)
    except Exception as e:
        print_error(str(e))
        sys.exit(1)


@cli.command()
@click.option('-a', '--audio', required=True, type=click.Path(exists=True),
              help='Audio file to scan for hidden data')
def detect(audio):
    """Steganaliz — gizli veri tespiti (Detect hidden steganography)."""
    print_banner()

    try:
        engine = SteganographyEngine()

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Running steganalysis...", total=None)
            result = engine.detect(audio)

        # Display results
        table = Table(
            title="[bold cyan]🔍 Steganalysis Report[/bold cyan]",
            box=box.ROUNDED, border_style="cyan",
        )
        table.add_column("Test", style="cyan")
        table.add_column("Result", style="white")

        # Verdict with color
        score = result['detection_score']
        if score >= 0.7:
            verdict_style = "[bold red]"
        elif score >= 0.4:
            verdict_style = "[bold yellow]"
        else:
            verdict_style = "[bold green]"

        table.add_row("Verdict", f"{verdict_style}{result['verdict']}[/]")
        table.add_row("Confidence", result['confidence'])
        table.add_row("Detection Score", f"{result['detection_score']}/1.0")
        table.add_row("", "")
        table.add_row("Chi-Square Value", str(result['chi_square']))
        table.add_row("P-Value", str(result['p_value']))
        table.add_row("Chi-Square Suspicious",
                      "⚠ Yes" if result['is_suspicious'] else "✓ No")
        table.add_row("", "")
        table.add_row("LSB 1s Ratio",
                      f"{result['lsb_ones_ratio']} (expected: ~0.5)")
        table.add_row("LSB Distribution Anomaly",
                      "⚠ Yes" if result['lsb_anomaly'] else "✓ Normal")
        table.add_row("Runs Ratio",
                      f"{result['runs_ratio']} (expected: ~1.0)")
        table.add_row("Runs Anomaly",
                      "⚠ Yes" if result['runs_anomaly'] else "✓ Normal")
        table.add_row("", "")
        table.add_row("Samples Analyzed",
                      f"{result['total_samples']:,}")
        table.add_row("Valid Pairs",
                      f"{result['valid_pairs_analyzed']:,}")

        console.print(table)

    except Exception as e:
        print_error(str(e))
        sys.exit(1)


@cli.command()
@click.option('-a', '--audio', required=True, type=click.Path(exists=True),
              help='Audio file')
def info(audio):
    """Ses dosyası bilgilerini göster (Show audio file info)."""
    print_banner()

    try:
        from steganopy.core.utils import get_audio_info, get_audio_format
        info_data = get_audio_info(audio)
        fmt = get_audio_format(audio)

        table = Table(
            title="[bold cyan]🎵 Audio File Information[/bold cyan]",
            box=box.ROUNDED, border_style="cyan",
        )
        table.add_column("Property", style="cyan")
        table.add_column("Value", style="white")

        table.add_row("File", info_data['filename'])
        table.add_row("Format", fmt['format_name'])
        table.add_row("MIME Type", fmt['mime_type'])
        table.add_row("Size", info_data['file_size_human'])
        table.add_row("Duration", info_data['duration_human'])
        table.add_row("Sample Rate", f"{info_data['framerate']} Hz")
        table.add_row("Channels", str(info_data['channels']))
        table.add_row("Bit Depth", f"{info_data['sample_width_bits']} bit")
        table.add_row("Total Frames", f"{info_data['n_frames']:,}")
        table.add_row("Total Samples", f"{info_data['total_samples']:,}")
        table.add_row("Sample Range",
                       f"{info_data['sample_min']} to {info_data['sample_max']}")

        console.print(table)

    except Exception as e:
        print_error(str(e))
        sys.exit(1)


@cli.command()
@click.option('-i', '--input', 'input_file', required=True,
              type=click.Path(exists=True),
              help='Input audio file (MP3, FLAC, OGG, M4A, etc.)')
@click.option('-o', '--output', default=None, type=click.Path(),
              help='Output WAV file path')
def convert(input_file, output):
    """Ses formatını WAV'a çevir (Convert audio to WAV)."""
    print_banner()

    try:
        from steganopy.core.utils import convert_to_wav, get_audio_format
        fmt = get_audio_format(input_file)
        print_info(f"Input format: {fmt['format_name']}")

        wav_path = convert_to_wav(input_file, output)
        print_success(f"Converted to WAV: [bold]{wav_path}[/bold]")

    except Exception as e:
        print_error(str(e))
        sys.exit(1)


@cli.command()
@click.option('-o', '--output', default='test_audio.wav',
              help='Output file path')
@click.option('-d', '--duration', default=10.0,
              help='Duration in seconds')
@click.option('-f', '--frequency', default=440.0,
              help='Frequency in Hz')
@click.option('-r', '--rate', default=44100,
              help='Sample rate')
@click.option('-c', '--channels', default=1, type=click.Choice(['1', '2']),
              help='Channels')
def generate(output, duration, frequency, rate, channels):
    """Test ses dosyası oluştur (Generate test WAV file)."""
    print_banner()

    try:
        path = SteganographyEngine.generate_test_audio(
            output, duration=duration, frequency=frequency,
            sample_rate=rate, channels=int(channels)
        )
        print_success(f"Test audio generated: [bold]{path}[/bold]")
        print_info(f"Duration: {duration}s | Frequency: {frequency}Hz | "
                   f"Rate: {rate}Hz | Channels: {channels}")
    except Exception as e:
        print_error(str(e))
        sys.exit(1)


@cli.command()
def techniques():
    """Kullanılabilir teknikleri listele (List techniques)."""
    print_banner()

    techs = SteganographyEngine.list_techniques()
    for key, tech in techs.items():
        panel = Panel(
            f"[white]{tech['description']}[/white]\n\n"
            f"[cyan]Capacity:[/cyan]   {tech['capacity']}\n"
            f"[cyan]Quality:[/cyan]    {tech['quality']}\n"
            f"[cyan]Robustness:[/cyan] {tech['robustness']}",
            title=f"[bold cyan]{tech['name']}[/bold cyan]",
            subtitle=f"[dim]--technique {key}[/dim]",
            border_style="cyan",
            box=box.ROUNDED,
            padding=(1, 2),
        )
        console.print(panel)


@cli.command()
def ciphers():
    """Şifreleme algoritmalarını listele (List encryption ciphers)."""
    print_banner()

    cipher_list = CryptoManager.list_ciphers()

    table = Table(
        title="[bold cyan]🔐 Available Encryption Algorithms[/bold cyan]",
        box=box.ROUNDED, border_style="cyan",
    )
    table.add_column("ID", style="dim", width=3)
    table.add_column("Cipher", style="cyan")
    table.add_column("Key Size", style="white")
    table.add_column("Description", style="dim", width=50)

    name_to_flag = {
        'AES-256-GCM': 'aes-gcm',
        'AES-256-CBC': 'aes-cbc',
        'ChaCha20-Poly1305': 'chacha20',
        '3DES-CBC': '3des',
        'Blowfish-CBC': 'blowfish',
        'XOR (Basic)': 'xor',
    }

    for cid, info in cipher_list.items():
        flag = name_to_flag.get(info['name'], '')
        table.add_row(
            str(cid),
            f"{info['name']}\n[dim]--cipher {flag}[/dim]",
            f"{info['key_size']} bit",
            info['description'],
        )

    console.print(table)
    print_info("[bold]Default:[/bold] AES-256-GCM (authenticated encryption)")
    print_warning("[bold]XOR is NOT secure[/bold] — use only for basic obfuscation")


# ── Display Helpers ──────────────────────────────────────────

def _display_encode_result(result, audio_path, output_path, encrypted, cipher):
    table = Table(
        title="[bold green]✓ Encoding Successful[/bold green]",
        box=box.ROUNDED, border_style="green",
    )
    table.add_column("Property", style="cyan")
    table.add_column("Value", style="white")

    table.add_row("Technique", str(result.get('technique', 'N/A')))

    if 'bits_per_sample' in result:
        table.add_row("LSB Depth", f"{result['bits_per_sample']} bit(s)")
    if 'chip_rate' in result:
        table.add_row("Chip Rate", str(result['chip_rate']))

    table.add_row("Original Size", format_size(result['original_data_size']))
    table.add_row("Payload Size", format_size(result['payload_size']))

    if result.get('compressed'):
        table.add_row("Compressed", "[green]Yes[/green]")

    if encrypted:
        table.add_row("Cipher", f"[green]{result.get('cipher', cipher)}[/green]")
    else:
        table.add_row("Encrypted", "[yellow]No[/yellow]")

    table.add_row("Capacity Used", f"{result['capacity_used_percent']}%")
    table.add_row("SNR", f"{result.get('snr_db', 'N/A')} dB")
    table.add_row("Input", os.path.basename(audio_path))
    table.add_row("Output", os.path.basename(output_path))

    console.print(table)

    snr = result.get('snr_db', 0)
    if snr > 60:
        print_info("[green]Audio quality: Excellent[/green] — Imperceptible")
    elif snr > 40:
        print_info("[green]Audio quality: Very Good[/green] — Nearly indistinguishable")
    elif snr > 20:
        print_info("[yellow]Audio quality: Good[/yellow] — Slight artifacts possible")
    else:
        print_warning("[red]Audio quality: Fair[/red] — Noticeable artifacts")


def _display_decode_result(result):
    table = Table(
        title="[bold green]✓ Decoding Successful[/bold green]",
        box=box.ROUNDED, border_style="green",
    )
    table.add_column("Property", style="cyan")
    table.add_column("Value", style="white")

    table.add_row("Technique",
                  result.get('technique_name', result.get('technique', 'N/A')))
    table.add_row("Data Size", format_size(result['data_size']))
    table.add_row("Encrypted",
                  "[green]Decrypted ✓[/green]" if result['encrypted'] else "No")
    table.add_row("Compressed",
                  "[green]Decompressed ✓[/green]" if result['compressed'] else "No")
    table.add_row("Hash Verified",
                  "[green]✓ Passed[/green]" if result['hash_verified'] else "[red]✗ Failed[/red]")

    if result.get('detected_type'):
        dt = result['detected_type']
        table.add_row("Detected Type", f"{dt['description']} ({dt['mime_type']})")

    if result.get('is_bundle'):
        table.add_row("Type", f"📦 Bundle ({len(result.get('extracted_files', []))} files)")
        table.add_row("Extracted To", result.get('saved_to', 'N/A'))
    elif result['is_file']:
        table.add_row("Type", "📄 File")
        table.add_row("Filename", result.get('filename', 'N/A'))
        if 'saved_to' in result:
            table.add_row("Saved To", result['saved_to'])
    else:
        table.add_row("Type", "💬 Text Message")

    console.print(table)

    if result.get('is_bundle') and result.get('extracted_files'):
        file_table = Table(
            title="[bold cyan]📦 Extracted Files[/bold cyan]",
            box=box.ROUNDED, border_style="cyan",
        )
        file_table.add_column("#", style="dim")
        file_table.add_column("File", style="white")
        for i, f in enumerate(result['extracted_files'], 1):
            file_table.add_row(str(i), os.path.basename(f))
        console.print(file_table)

    elif not result['is_file']:
        try:
            text = result['data'].decode('utf-8')
            panel = Panel(
                text,
                title="[bold cyan]📩 Hidden Message[/bold cyan]",
                border_style="cyan",
                box=box.ROUNDED,
                padding=(1, 2),
            )
            console.print(panel)
        except UnicodeDecodeError:
            print_warning("Data is binary. Use --output-dir to save as file.")


def _display_analysis(result):
    info_data = result['audio_info']
    caps = result['capacities']

    info_table = Table(
        title="[bold cyan]🎵 Audio Analysis[/bold cyan]",
        box=box.ROUNDED, border_style="cyan",
    )
    info_table.add_column("Property", style="cyan")
    info_table.add_column("Value", style="white")

    info_table.add_row("File", info_data['filename'])
    info_table.add_row("Size", info_data['file_size_human'])
    info_table.add_row("Duration", info_data['duration_human'])
    info_table.add_row("Sample Rate", f"{info_data['framerate']} Hz")
    info_table.add_row("Channels",
                        f"{info_data['channels']} ({'Stereo' if info_data['channels'] == 2 else 'Mono'})")
    info_table.add_row("Bit Depth", f"{info_data['sample_width_bits']} bit")

    console.print(info_table)

    cap_table = Table(
        title="[bold cyan]📊 Capacity Analysis[/bold cyan]",
        box=box.ROUNDED, border_style="cyan",
    )
    cap_table.add_column("Technique", style="cyan")
    cap_table.add_column("Capacity", style="green")
    cap_table.add_column("Quality Impact", style="yellow")
    cap_table.add_column("Robustness", style="dim")

    if 'lsb' in caps and 'error' not in caps['lsb']:
        lsb = caps['lsb']
        cap_table.add_row("LSB (1 bit)", lsb['1_bit']['capacity_human'], "Minimal", "Low")
        cap_table.add_row("LSB (2 bit)", lsb['2_bit']['capacity_human'], "Low", "Low")
        cap_table.add_row("LSB (4 bit)", lsb['4_bit']['capacity_human'], "Moderate", "Low")

    if 'phase' in caps and 'error' not in caps['phase']:
        cap_table.add_row("Phase Coding", caps['phase']['capacity_human'], "Very Low", "Medium")

    if 'echo' in caps and 'error' not in caps['echo']:
        cap_table.add_row("Echo Hiding", caps['echo']['capacity_human'], "Minimal", "Medium")

    if 'spread' in caps and 'error' not in caps['spread']:
        cap_table.add_row("Spread Spectrum", caps['spread']['capacity_human'], "Minimal", "High")

    console.print(cap_table)


def main():
    cli()


if __name__ == '__main__':
    main()
