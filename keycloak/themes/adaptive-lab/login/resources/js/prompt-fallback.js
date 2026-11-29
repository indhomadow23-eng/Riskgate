/*
 * Keycloak's passkey registration (webauthnRegister.js) asks for a passkey name with
 * window.prompt(). Some embedded browsers (for example Electron-based app browsers)
 * do not support prompt() and throw "prompt() is not supported", which aborts the
 * registration after the passkey was already created. Fall back to the default name.
 * Normal browsers keep the usual dialog.
 */
(function () {
  "use strict";
  var original = window.prompt;
  window.prompt = function (message, defaultValue) {
    try {
      if (typeof original === "function") {
        return original.call(window, message, defaultValue);
      }
    } catch (e) {
      /* prompt() unavailable: use the default name below */
    }
    return defaultValue === undefined ? "" : defaultValue;
  };
})();
