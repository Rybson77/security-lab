/* ============================================================================
   engine/dataFlow.js — the step-based data-flow visualization engine.

   A generic 5-station pipeline (KLIENT → HTTP POŽADAVEK → BACKEND → DATABÁZE →
   ODPOVĚĎ), identical for every vulnerability. A vuln module supplies an ordered
   list of `steps`; this engine renders the travelling packet, per-step data,
   inline annotations, highlighted code, optional resource meters, and full
   step navigation (next / prev / jump-to-stage / replay / autoplay).

   Each step:
     { stage:0..4, dataLabel?, data, dataSafe?, note, noteState, flaw?, fix?,
       fixLabel?, code?, meters?, title? }
   ========================================================================== */
var SecurityLab = (window.SecurityLab = window.SecurityLab || {});

(function (SL) {
  'use strict';
  var util = SL.util;
  var el = util.el;

  function FlowEngine(mount, opts) {
    this.mount = mount;
    this.opts = opts || {};
    this.steps = [];
    this.index = 0;
    this.timer = null;
    this._built = false;
  }

  FlowEngine.prototype.load = function (steps) {
    this.pause();
    this.steps = steps || [];
    this.index = 0;
    this._build();
    if (this.steps.length) this.goto(0);
    else this._renderIdle();
  };

  FlowEngine.prototype._renderIdle = function () {
    util.clear(this.mount);
    this.mount.appendChild(el('div', { class: 'flow-idle', html:
      util.icon('packet', 'ic') +
      '<p>Spusťte útok v simulovaném prohlížeči a sledujte zde, jak data putují ' +
      'systémem — krok za krokem, s vyznačením míst, kde útok uspěje nebo je zablokován.</p>' }));
    this._built = false;
  };

  FlowEngine.prototype._build = function () {
    util.clear(this.mount);
    var self = this;

    /* --- track with stations, line, packet --- */
    var track = el('div', { class: 'flow-track' });
    var line = el('div', { class: 'flow-line' }, [el('div', { class: 'flow-fill' })]);
    var packet = el('div', { class: 'flow-packet' });
    track.appendChild(line);
    track.appendChild(packet);

    this.stationEls = [];
    SL.STATIONS.forEach(function (st, i) {
      var node = el('div', { class: 'node', html: util.icon(st.icon) });
      var btn = el('button', { class: 'station ' + st.cls, dataset: { stage: i },
        type: 'button', title: 'Skočit na: ' + st.name,
        onClick: function () { self._jumpToStage(i); } }, [
        node,
        el('div', { class: 'st-name', text: st.name })
      ]);
      track.appendChild(btn);
      self.stationEls.push(btn);
    });
    this.trackEl = track;
    this.lineEl = line;
    this.packetEl = packet;
    this.fillEl = line.firstChild;

    /* --- stage detail --- */
    this.stageEl = el('div', { class: 'flow-stage' });

    /* --- controls --- */
    this.prevBtn = el('button', { class: 'btn sm ghost', type: 'button',
      onClick: function () { self.prev(); }, html: util.icon('prev') + 'Předchozí' });
    this.nextBtn = el('button', { class: 'btn sm primary', type: 'button',
      onClick: function () { self.next(); }, html: 'Další krok' + util.icon('next') });
    this.replayBtn = el('button', { class: 'btn sm ghost', type: 'button',
      onClick: function () { self.replay(); }, html: util.icon('replay') + 'Přehrát znovu' });
    this.counterEl = el('span', { class: 'step-counter' });

    this.autoBtn = el('button', { class: 'btn sm ghost', type: 'button',
      onClick: function () { self.toggleAuto(); }, html: util.icon('play') + 'Automaticky' });

    var controls = el('div', { class: 'flow-controls' }, [
      this.prevBtn, this.nextBtn,
      el('span', { class: 'spacer' }),
      this.counterEl,
      el('span', { class: 'spacer' }),
      this.autoBtn, this.replayBtn
    ]);

    this.mount.appendChild(track);
    this.mount.appendChild(this.stageEl);
    this.mount.appendChild(controls);
    this._built = true;
  };

  FlowEngine.prototype._jumpToStage = function (stageIdx) {
    // jump to the LAST step at or before this stage that matches, else first match
    var match = -1;
    for (var i = 0; i < this.steps.length; i++) {
      if (this.steps[i].stage === stageIdx) { match = i; break; }
    }
    if (match === -1) {
      // nearest step whose stage is closest
      var best = 0, bestD = Infinity;
      for (var j = 0; j < this.steps.length; j++) {
        var d = Math.abs(this.steps[j].stage - stageIdx);
        if (d < bestD) { bestD = d; best = j; }
      }
      match = best;
    }
    this.pause();
    this.goto(match);
  };

  FlowEngine.prototype.goto = function (i) {
    if (!this.steps.length) return;
    this.index = Math.max(0, Math.min(i, this.steps.length - 1));
    var step = this.steps[this.index];
    var stage = step.stage;

    /* packet + fill — the track has no horizontal padding, so the 5 grid
       columns' centres fall exactly on 10/30/50/70/90 % */
    this.packetEl.style.left = (stage * 20 + 10) + '%';
    this.fillEl.style.width = (stage / 4 * 100) + '%';
    this.packetEl.className = 'flow-packet' +
      (step.noteState === 'safe' ? ' safe' : step.noteState === 'danger' ? ' danger'
        : step.noteState === 'warn' ? ' warn' : '');
    if (step.blocked) {
      this.packetEl.classList.add('blocked');
      var pe = this.packetEl;
      setTimeout(function () { pe.classList.remove('blocked'); }, 500);
    }

    /* stations state */
    this.stationEls.forEach(function (btn, idx) {
      var s = 'upcoming';
      if (idx < stage) s = 'done';
      else if (idx === stage) s = 'active';
      btn.dataset.state = s;
      btn.classList.remove('s-danger', 's-safe', 's-warn');
      if (idx === stage && step.noteState === 'danger') btn.classList.add('s-danger');
      if (idx === stage && step.noteState === 'safe') btn.classList.add('s-safe');
      if (idx === stage && step.noteState === 'warn') btn.classList.add('s-warn');
    });

    this._renderStage(step);

    /* controls */
    this.counterEl.textContent = 'Krok ' + (this.index + 1) + ' / ' + this.steps.length;
    this.prevBtn.disabled = this.index === 0;
    this.nextBtn.disabled = this.index === this.steps.length - 1;

    if (this.opts.onStep) this.opts.onStep(this.index, step);
  };

  FlowEngine.prototype._renderData = function (step) {
    var wrap = el('div', { class: 'data-wrap' + (step.dataSafe ? ' safe' : '') });
    var d = step.data;
    if (d == null) { wrap.textContent = '—'; return wrap; }
    if (typeof d === 'string') { wrap.textContent = d; return wrap; }
    if (d.html) { wrap.innerHTML = d.html; return wrap; }
    if (Array.isArray(d)) {
      d.forEach(function (seg) {
        if (seg.br) { wrap.appendChild(document.createElement('br')); return; }
        var cls = seg.taint ? 'taint' : seg.label ? 'data-label' : null;
        wrap.appendChild(el('span', { class: cls, text: seg.t }));
      });
      return wrap;
    }
    wrap.textContent = String(d);
    return wrap;
  };

  FlowEngine.prototype._renderStage = function (step) {
    util.clear(this.stageEl);
    var st = SL.STATIONS[step.stage];

    /* left: data + code + meters */
    var left = el('div', { class: 'flow-data' }, [
      el('h4', { text: (step.dataLabel || 'Data v tomto kroku') + ' · ' + st.name })
    ]);
    left.appendChild(this._renderData(step));
    if (step.code) left.appendChild(util.renderCode(step.code));
    if (step.meters && step.meters.length) {
      var meters = el('div', { class: 'meters' });
      step.meters.forEach(function (m) {
        var cls = 'meter' + (m.value >= 90 ? ' crit' : m.value >= 60 ? ' warn' : '');
        var bar = el('div', { class: 'bar' }, [el('i')]);
        bar.firstChild.style.width = Math.max(0, Math.min(100, m.value)) + '%';
        meters.appendChild(el('div', { class: cls }, [
          el('div', { class: 'meter-top', html:
            '<span>' + util.escapeHtml(m.label) + '</span><span class="mv">' + util.escapeHtml(m.display || (m.value + ' %')) + '</span>' }),
          bar
        ]));
      });
      left.appendChild(meters);
    }

    /* right: annotation */
    var noteCls = 'note-card' + (step.noteState === 'danger' ? ' danger' : step.noteState === 'safe' ? ' safe'
      : step.noteState === 'warn' ? ' warn' : '');
    var note = el('div', { class: noteCls });
    note.innerHTML = step.note || '';
    var right = el('div', { class: 'flow-note' }, [
      el('h4', { text: 'Anotace' }),
      note
    ]);
    var extras = el('div', { class: 'note-extra' });
    if (step.fixLabel) {
      extras.appendChild(el('div', { class: 'badge safe',
        html: '<span class="dot"></span>Aktivní opatření: ' + util.escapeHtml(step.fixLabel) }));
    }
    if (step.flaw && this.opts.onFlawLink) {
      var self = this;
      extras.appendChild(el('a', { class: 'note-flaw-link', href: '#',
        onClick: function (e) { e.preventDefault(); self.opts.onFlawLink(step.flaw); },
        html: util.icon('link') + 'Zobrazit související chybu' }));
    }
    if (extras.childNodes.length) note.appendChild(extras);

    this.stageEl.appendChild(left);
    this.stageEl.appendChild(right);
  };

  FlowEngine.prototype.next = function () { if (this.index < this.steps.length - 1) this.goto(this.index + 1); };
  FlowEngine.prototype.prev = function () { if (this.index > 0) this.goto(this.index - 1); };
  FlowEngine.prototype.replay = function () { this.pause(); this.goto(0); };

  FlowEngine.prototype.toggleAuto = function () {
    if (this.timer) this.pause();
    else this.play();
  };
  FlowEngine.prototype.play = function () {
    var self = this;
    if (this.index >= this.steps.length - 1) this.goto(0);
    this.autoBtn.innerHTML = util.icon('pause') + 'Pozastavit';
    this.autoBtn.classList.add('primary');
    this.timer = setInterval(function () {
      if (self.index >= self.steps.length - 1) { self.pause(); return; }
      self.next();
    }, 2000);
  };
  FlowEngine.prototype.pause = function () {
    if (this.timer) { clearInterval(this.timer); this.timer = null; }
    if (this.autoBtn) {
      this.autoBtn.innerHTML = util.icon('play') + 'Automaticky';
      this.autoBtn.classList.remove('primary');
    }
  };

  SL.FlowEngine = FlowEngine;
})(SecurityLab);
