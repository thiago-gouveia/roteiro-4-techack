/**
 * injected.js — executa no contexto da página (não no content script isolado).
 * Intercepta chamadas de fingerprinting e envia eventos via postMessage.
 *
 * Canvas  : toDataURL, getImageData
 * WebGL   : getParameter, getExtension (WEBGL_debug_renderer_info)
 * Audio   : createOscillator, createDynamicsCompressor (AudioContext e OfflineAudioContext)
 */
(function () {
  'use strict';

  function report(category, method, details) {
    window.postMessage(
      {
        source:   'privacy-guardian-injected',
        type:     'FINGERPRINT_DETECTED',
        category,
        method,
        details
      },
      '*'
    );
  }

  // ── Canvas fingerprinting ───────────────────────────────────────────────────
  const _toDataURL = HTMLCanvasElement.prototype.toDataURL;
  HTMLCanvasElement.prototype.toDataURL = function (...args) {
    report('canvas', 'toDataURL', { mimeType: args[0] || 'image/png' });
    return _toDataURL.apply(this, args);
  };

  const _getImageData = CanvasRenderingContext2D.prototype.getImageData;
  CanvasRenderingContext2D.prototype.getImageData = function (...args) {
    report('canvas', 'getImageData', {
      x: args[0], y: args[1], width: args[2], height: args[3]
    });
    return _getImageData.apply(this, args);
  };

  // ── WebGL fingerprinting ────────────────────────────────────────────────────
  // Parameters commonly queried for fingerprinting
  const FINGERPRINT_GL_PARAMS = new Set([
    0x1F00, // VENDOR
    0x1F01, // RENDERER
    0x1F02, // VERSION
    0x8B8C, // SHADING_LANGUAGE_VERSION
    0x9245, // UNMASKED_VENDOR_WEBGL  (via WEBGL_debug_renderer_info)
    0x9246, // UNMASKED_RENDERER_WEBGL
  ]);

  function patchWebGLGetParameter(proto) {
    const _getParameter = proto.getParameter;
    proto.getParameter = function (param) {
      if (FINGERPRINT_GL_PARAMS.has(param)) {
        report('webgl', 'getParameter', { param: '0x' + param.toString(16) });
      }
      return _getParameter.call(this, param);
    };
  }

  if (typeof WebGLRenderingContext !== 'undefined') {
    patchWebGLGetParameter(WebGLRenderingContext.prototype);
  }
  if (typeof WebGL2RenderingContext !== 'undefined') {
    patchWebGLGetParameter(WebGL2RenderingContext.prototype);
  }

  // Intercept WEBGL_debug_renderer_info extension request
  function patchGetExtension(proto) {
    const _getExtension = proto.getExtension;
    proto.getExtension = function (name) {
      if (name === 'WEBGL_debug_renderer_info') {
        report('webgl', 'WEBGL_debug_renderer_info', {});
      }
      return _getExtension.call(this, name);
    };
  }

  if (typeof WebGLRenderingContext !== 'undefined') {
    patchGetExtension(WebGLRenderingContext.prototype);
  }
  if (typeof WebGL2RenderingContext !== 'undefined') {
    patchGetExtension(WebGL2RenderingContext.prototype);
  }

  // ── AudioContext fingerprinting ─────────────────────────────────────────────
  function patchAudioContext(Ctx) {
    if (!Ctx) return;

    const _createOscillator = Ctx.prototype.createOscillator;
    Ctx.prototype.createOscillator = function (...args) {
      report('audio', 'createOscillator', { ctxType: Ctx.name });
      return _createOscillator.apply(this, args);
    };

    const _createDynamicsCompressor = Ctx.prototype.createDynamicsCompressor;
    Ctx.prototype.createDynamicsCompressor = function (...args) {
      report('audio', 'createDynamicsCompressor', { ctxType: Ctx.name });
      return _createDynamicsCompressor.apply(this, args);
    };
  }

  patchAudioContext(window.AudioContext || window.webkitAudioContext || null);
  patchAudioContext(typeof OfflineAudioContext !== 'undefined' ? OfflineAudioContext : null);

})();
