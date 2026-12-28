/*
 * dev_alsa.h — Layer 2 derived helper for sound/ (ALSA PCM virtual/USB audio testing).
 * Inherits dev_base.h. Provides deterministic PCM discovery, hw/sw params setup, prepare/start/drop.
 */
#ifndef LLM_ASSIST_DEV_ALSA_H
#define LLM_ASSIST_DEV_ALSA_H

#include "dev_base.h"
#include <sound/asound.h>
#include <sys/ioctl.h>

static inline void la_alsa_mask_set(struct snd_mask *m, unsigned int bit) {
    if (bit < SNDRV_MASK_MAX)
        m->bits[bit / 32] |= (1U << (bit % 32));
}

static inline void la_alsa_mask_any(struct snd_mask *m) {
    memset(m->bits, 0xff, sizeof(m->bits));
}

static inline void la_alsa_interval_set(struct snd_interval *iv, unsigned int min_v, unsigned int max_v) {
    memset(iv, 0, sizeof(*iv));
    iv->min = min_v;
    iv->max = max_v;
    iv->integer = 1;
}

static inline void la_alsa_hw_params_any(struct snd_pcm_hw_params *p) {
    memset(p, 0, sizeof(*p));
    for (int i = SNDRV_PCM_HW_PARAM_FIRST_MASK; i <= SNDRV_PCM_HW_PARAM_LAST_MASK; i++)
        la_alsa_mask_any(&p->masks[i - SNDRV_PCM_HW_PARAM_FIRST_MASK]);
    for (int i = SNDRV_PCM_HW_PARAM_FIRST_INTERVAL; i <= SNDRV_PCM_HW_PARAM_LAST_INTERVAL; i++)
        la_alsa_interval_set(&p->intervals[i - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL], 0, ~0U);
    p->rmask = ~0U;
    p->cmask = 0;
    p->info = ~0U;
}

static inline int la_alsa_open_pcm(int card, int dev, int capture) {
    char path[64];
    snprintf(path, sizeof(path), "/dev/snd/pcmC%dD%d%c", card, dev, capture ? 'c' : 'p');
    return open(path, O_RDWR | O_NONBLOCK);
}

static inline int la_alsa_find_and_open_pcm(int capture) {
    for (int c = 0; c < 8; c++) {
        for (int d = 0; d < 4; d++) {
            int fd = la_alsa_open_pcm(c, d, capture);
            if (fd >= 0)
                return fd;
        }
    }
    return -1;
}

/* Configure deterministic standard PCM params (S16_LE, interleaved, rate/ch/period) so routing stays frozen. */
static inline int la_alsa_setup_pcm(int fd, unsigned int rate, unsigned int channels,
                                    unsigned int period_frames, unsigned int periods) {
    struct snd_pcm_hw_params hw;
    la_alsa_hw_params_any(&hw);

    memset(&hw.masks[SNDRV_PCM_HW_PARAM_ACCESS - SNDRV_PCM_HW_PARAM_FIRST_MASK], 0, sizeof(struct snd_mask));
    la_alsa_mask_set(&hw.masks[SNDRV_PCM_HW_PARAM_ACCESS - SNDRV_PCM_HW_PARAM_FIRST_MASK],
                     SNDRV_PCM_ACCESS_RW_INTERLEAVED);

    memset(&hw.masks[SNDRV_PCM_HW_PARAM_FORMAT - SNDRV_PCM_HW_PARAM_FIRST_MASK], 0, sizeof(struct snd_mask));
    la_alsa_mask_set(&hw.masks[SNDRV_PCM_HW_PARAM_FORMAT - SNDRV_PCM_HW_PARAM_FIRST_MASK],
                     SNDRV_PCM_FORMAT_S16_LE);

    if (channels > 0)
        la_alsa_interval_set(&hw.intervals[SNDRV_PCM_HW_PARAM_CHANNELS - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL],
                             channels, channels);
    if (rate > 0)
        la_alsa_interval_set(&hw.intervals[SNDRV_PCM_HW_PARAM_RATE - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL],
                             rate, rate);
    if (period_frames > 0)
        la_alsa_interval_set(&hw.intervals[SNDRV_PCM_HW_PARAM_PERIOD_SIZE - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL],
                             period_frames, period_frames);
    if (periods > 0)
        la_alsa_interval_set(&hw.intervals[SNDRV_PCM_HW_PARAM_PERIODS - SNDRV_PCM_HW_PARAM_FIRST_INTERVAL],
                             periods, periods);

    if (ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &hw) < 0) {
        /* Fallback: let kernel pick any supported params */
        la_alsa_hw_params_any(&hw);
        if (ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS, &hw) < 0)
            return -1;
    }

    struct snd_pcm_sw_params sw;
    memset(&sw, 0, sizeof(sw));
    sw.tstamp_mode = SNDRV_PCM_TSTAMP_NONE;
    sw.period_step = 1;
    sw.avail_min = 1;
    sw.start_threshold = 1;
    sw.stop_threshold = (period_frames && periods) ? (period_frames * periods) : 4096;
    sw.boundary = 1UL << 30;
    (void)ioctl(fd, SNDRV_PCM_IOCTL_SW_PARAMS, &sw);
    return ioctl(fd, SNDRV_PCM_IOCTL_PREPARE);
}

static inline int la_alsa_start(int fd) { return ioctl(fd, SNDRV_PCM_IOCTL_START); }
static inline int la_alsa_drop(int fd)  { return ioctl(fd, SNDRV_PCM_IOCTL_DROP); }
static inline int la_alsa_drain(int fd) { return ioctl(fd, SNDRV_PCM_IOCTL_DRAIN); }

#endif /* LLM_ASSIST_DEV_ALSA_H */
