/* ============================================================================
   engine/progress.js — tracks which fixes are applied per vulnerability and
   computes the overall SECURED state. In-memory only (no storage APIs), as the
   simulation must work in sandboxed file:// contexts.
   ========================================================================== */
var SecurityLab = (window.SecurityLab = window.SecurityLab || {});

(function (SL) {
  'use strict';

  // state[vulnId] = Set of applied fix ids
  var state = {};

  function bucket(vulnId) {
    if (!state[vulnId]) state[vulnId] = {};
    return state[vulnId];
  }

  var progress = {
    isApplied: function (vulnId, fixId) { return !!bucket(vulnId)[fixId]; },

    setApplied: function (vulnId, fixId, on) {
      if (on) bucket(vulnId)[fixId] = true;
      else delete bucket(vulnId)[fixId];
    },

    appliedSet: function (vulnId) {
      return Object.keys(bucket(vulnId));
    },

    count: function (vulnId) { return Object.keys(bucket(vulnId)).length; },

    reset: function (vulnId) { state[vulnId] = {}; },

    // summary used by dashboard + header
    summary: function (vulnId, totalFixes) {
      var applied = progress.count(vulnId);
      return {
        applied: applied,
        total: totalFixes,
        secured: totalFixes > 0 && applied >= totalFixes,
        ratio: totalFixes ? applied / totalFixes : 0
      };
    }
  };

  SL.progress = progress;
})(SecurityLab);
