// Browser Web Audio queue player for PotemkinWeb (potemkin-audio CaptureAudioBackend bridge).

export class WebAudioPlayer {
  constructor() {
    this.ctx = null;
    this.enabled = true;
    this.lastPlayed = null;
    this.clipsPlayed = 0;
  }

  ensureContext() {
    if (!this.enabled) return null;
    if (!this.ctx) {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return null;
      this.ctx = new AudioCtx();
    }
    if (this.ctx.state === "suspended") {
      this.ctx.resume().catch(() => {});
    }
    return this.ctx;
  }

  drainAndPlay(sandbox) {
    const metaRaw = sandbox.drain_audio_json();
    let metas = [];
    try {
      metas = JSON.parse(metaRaw);
    } catch {
      return [];
    }
    if (!metas.length) return [];

    const flat = sandbox.drain_audio_samples();
    const ctx = this.ensureContext();
    let offset = 0;
    const summary = [];

    for (const meta of metas) {
      const count = meta.samples_len || meta.frames * meta.channels;
      const chunk = flat.slice(offset, offset + count);
      offset += count;
      summary.push(meta);
      this.clipsPlayed += 1;
      this.lastPlayed = {
        sampleRate: meta.sample_rate,
        channels: meta.channels,
        frames: meta.frames,
        durationMs: meta.duration_ms,
      };

      if (ctx && meta.frames > 0 && meta.channels > 0) {
        try {
          const buf = ctx.createBuffer(meta.channels, meta.frames, meta.sample_rate);
          for (let ch = 0; ch < meta.channels; ch += 1) {
            const dst = buf.getChannelData(ch);
            for (let i = 0; i < meta.frames; i += 1) {
              dst[i] = chunk[i * meta.channels + ch] || 0;
            }
          }
          const src = ctx.createBufferSource();
          src.buffer = buf;
          src.connect(ctx.destination);
          src.start();
        } catch {
          // Headless / autoplay-restricted contexts still record clip metadata cleanly.
        }
      }
    }

    return summary;
  }
}
