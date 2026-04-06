"""
SteganoPy Web Application v2 - Enhanced Flask interface.

New features:
  - 6 cipher algorithm selection
  - Spread spectrum technique
  - Multi-file upload & bundling
  - Steganalysis detection endpoint
  - Audio format auto-conversion
"""

import os
import sys
import json
import traceback
from flask import (
    Flask, render_template, request, jsonify,
    send_file, session
)
from flask_cors import CORS
from werkzeug.utils import secure_filename

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from steganopy.core.engine import SteganographyEngine
from steganopy.core.crypto import CryptoManager, CIPHER_NAMES
from steganopy.core.utils import (
    get_audio_info, format_size, get_audio_format, SUPPORTED_AUDIO_FORMATS
)


def create_app():
    app = Flask(__name__,
                static_folder='static',
                template_folder='templates')

    app.secret_key = os.urandom(32)
    app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024
    CORS(app)

    upload_dir = os.path.join(os.path.dirname(__file__), 'uploads')
    output_dir = os.path.join(os.path.dirname(__file__), 'outputs')
    os.makedirs(upload_dir, exist_ok=True)
    os.makedirs(output_dir, exist_ok=True)

    ALLOWED_EXTENSIONS = {e.lstrip('.') for e in SUPPORTED_AUDIO_FORMATS}

    def allowed_file(filename):
        return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

    # ── Routes ────────────────────────────────────────────

    @app.route('/')
    def index():
        return render_template('index.html')

    @app.route('/api/analyze', methods=['POST'])
    def api_analyze():
        try:
            if 'audio' not in request.files:
                return jsonify({'error': 'No audio file provided'}), 400
            file = request.files['audio']
            if not file.filename or not allowed_file(file.filename):
                return jsonify({'error': f'Unsupported format. Supported: {", ".join(sorted(ALLOWED_EXTENSIONS))}'}), 400

            filename = secure_filename(file.filename)
            filepath = os.path.join(upload_dir, filename)
            file.save(filepath)

            engine = SteganographyEngine()
            result = engine.analyze(filepath)

            response = {
                'audio_info': result['audio_info'],
                'capacities': {}
            }
            caps = result['capacities']
            if 'lsb' in caps and 'error' not in caps['lsb']:
                response['capacities']['lsb'] = {
                    '1_bit': {'bytes': caps['lsb']['1_bit']['capacity_bytes'], 'human': caps['lsb']['1_bit']['capacity_human']},
                    '2_bit': {'bytes': caps['lsb']['2_bit']['capacity_bytes'], 'human': caps['lsb']['2_bit']['capacity_human']},
                    '4_bit': {'bytes': caps['lsb']['4_bit']['capacity_bytes'], 'human': caps['lsb']['4_bit']['capacity_human']},
                }
            if 'phase' in caps and 'error' not in caps['phase']:
                response['capacities']['phase'] = {'bytes': caps['phase']['capacity_bytes'], 'human': caps['phase']['capacity_human']}
            if 'echo' in caps and 'error' not in caps['echo']:
                response['capacities']['echo'] = {'bytes': caps['echo']['capacity_bytes'], 'human': caps['echo']['capacity_human']}
            if 'spread' in caps and 'error' not in caps['spread']:
                response['capacities']['spread'] = {'bytes': caps['spread']['capacity_bytes'], 'human': caps['spread']['capacity_human']}
            return jsonify(response)
        except Exception as e:
            return jsonify({'error': str(e)}), 500

    @app.route('/api/encode', methods=['POST'])
    def api_encode():
        try:
            if 'audio' not in request.files:
                return jsonify({'error': 'No audio file provided'}), 400
            audio_file = request.files['audio']
            if not audio_file.filename or not allowed_file(audio_file.filename):
                return jsonify({'error': 'Unsupported audio format'}), 400

            technique = request.form.get('technique', 'lsb')
            bits = int(request.form.get('bits', 1))
            password = request.form.get('password', '') or None
            cipher = request.form.get('cipher', 'aes-gcm')
            compress = request.form.get('compress', 'true') == 'true'
            message = request.form.get('message', '')
            chip_rate = int(request.form.get('chip_rate', 64))
            seed = int(request.form.get('seed', 42))

            # Get secret files (single or multiple)
            secret_files = request.files.getlist('secret_file')
            secret_files = [f for f in secret_files if f.filename]

            if not message and not secret_files:
                return jsonify({'error': 'Provide a message or file(s) to hide'}), 400

            audio_filename = secure_filename(audio_file.filename)
            audio_path = os.path.join(upload_dir, audio_filename)
            audio_file.save(audio_path)

            base, ext = os.path.splitext(audio_filename)
            output_filename = f"{base}_stegano.wav"
            output_path = os.path.join(output_dir, output_filename)

            kwargs = {}
            if technique == 'lsb':
                kwargs['bits_per_sample'] = bits
            elif technique == 'spread':
                kwargs['chip_rate'] = chip_rate
                kwargs['seed'] = seed

            engine = SteganographyEngine(technique=technique, **kwargs)

            if secret_files and len(secret_files) > 1:
                # Multiple files — bundle
                saved_paths = []
                for sf in secret_files:
                    sf_name = secure_filename(sf.filename)
                    sf_path = os.path.join(upload_dir, f"secret_{sf_name}")
                    sf.save(sf_path)
                    saved_paths.append(sf_path)

                result = engine.encode_files(
                    audio_path, saved_paths, output_path,
                    password=password, cipher=cipher, compress=compress
                )
                for p in saved_paths:
                    os.remove(p)
            elif secret_files:
                sf = secret_files[0]
                sf_name = secure_filename(sf.filename)
                sf_path = os.path.join(upload_dir, f"secret_{sf_name}")
                sf.save(sf_path)
                result = engine.encode_file(
                    audio_path, sf_path, output_path,
                    password=password, cipher=cipher, compress=compress
                )
                os.remove(sf_path)
            else:
                result = engine.encode_text(
                    audio_path, message, output_path,
                    password=password, cipher=cipher, compress=compress
                )

            result['output_filename'] = output_filename
            result['download_ready'] = True
            return jsonify(result)
        except Exception as e:
            traceback.print_exc()
            return jsonify({'error': str(e)}), 500

    @app.route('/api/decode', methods=['POST'])
    def api_decode():
        try:
            if 'audio' not in request.files:
                return jsonify({'error': 'No audio file provided'}), 400
            audio_file = request.files['audio']
            if not audio_file.filename or not allowed_file(audio_file.filename):
                return jsonify({'error': 'Unsupported audio format'}), 400

            password = request.form.get('password', '') or None
            audio_filename = secure_filename(audio_file.filename)
            audio_path = os.path.join(upload_dir, audio_filename)
            audio_file.save(audio_path)

            engine = SteganographyEngine()
            result = engine.decode(audio_path, password=password, output_dir=output_dir)

            response = {
                'technique': result.get('technique', 'Unknown'),
                'technique_name': result.get('technique_name', 'Unknown'),
                'encrypted': result['encrypted'],
                'compressed': result['compressed'],
                'is_file': result['is_file'],
                'filename': result.get('filename'),
                'data_size': result['data_size'],
                'data_size_human': format_size(result['data_size']),
                'hash_verified': result['hash_verified'],
            }

            if result.get('detected_type'):
                response['detected_type'] = result['detected_type']

            if result.get('is_bundle'):
                response['is_bundle'] = True
                response['extracted_files'] = [
                    os.path.basename(f) for f in result.get('extracted_files', [])
                ]

            if result['is_file']:
                response['saved_to'] = result.get('saved_to', '')
                response['download_filename'] = result.get('filename', 'extracted_file')
            else:
                try:
                    response['message'] = result['data'].decode('utf-8')
                except UnicodeDecodeError:
                    response['message'] = '[Binary data]'
                    response['is_binary'] = True

            return jsonify(response)
        except Exception as e:
            traceback.print_exc()
            return jsonify({'error': str(e)}), 500

    @app.route('/api/detect', methods=['POST'])
    def api_detect():
        """Steganalysis detection endpoint."""
        try:
            if 'audio' not in request.files:
                return jsonify({'error': 'No audio file provided'}), 400
            audio_file = request.files['audio']
            if not audio_file.filename or not allowed_file(audio_file.filename):
                return jsonify({'error': 'Unsupported audio format'}), 400

            audio_filename = secure_filename(audio_file.filename)
            audio_path = os.path.join(upload_dir, audio_filename)
            audio_file.save(audio_path)

            engine = SteganographyEngine()
            result = engine.detect(audio_path)

            # Remove non-serializable audio_info if present
            result.pop('audio_info', None)
            return jsonify(result)
        except Exception as e:
            traceback.print_exc()
            return jsonify({'error': str(e)}), 500

    @app.route('/api/ciphers')
    def api_ciphers():
        """List available ciphers."""
        return jsonify(CryptoManager.list_ciphers())

    @app.route('/api/download/<filename>')
    def api_download(filename):
        safe_filename = secure_filename(filename)
        filepath = os.path.join(output_dir, safe_filename)
        if not os.path.exists(filepath):
            return jsonify({'error': 'File not found'}), 404
        return send_file(filepath, as_attachment=True, download_name=safe_filename)

    @app.route('/api/generate-test', methods=['POST'])
    def api_generate_test():
        try:
            duration = float(request.form.get('duration', 10))
            frequency = float(request.form.get('frequency', 440))
            filename = 'test_audio.wav'
            filepath = os.path.join(output_dir, filename)
            SteganographyEngine.generate_test_audio(filepath, duration=duration, frequency=frequency)
            return jsonify({'filename': filename, 'message': f'Test audio: {duration}s, {frequency}Hz'})
        except Exception as e:
            return jsonify({'error': str(e)}), 500

    return app


if __name__ == '__main__':
    app = create_app()
    app.run(debug=True, port=8666)
