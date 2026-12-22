(function () {
  "use strict";
  if (typeof globalThis.DecodeBox !== "object" || globalThis.DecodeBox === null) {
    throw new Error("DECODEBOX_INVALID_BUNDLE: globalThis.DecodeBox is not defined.");
  }

  var requiredFunctions = [
    "capabilities",
    "listOperations",
    "executeOperation",
    "bake",
    "detect",
    "autoDecode",
    "inspect",
    "identify",
    "hints",
  ];
  var missing = [];
  for (var i = 0; i < requiredFunctions.length; i++) {
    if (typeof globalThis.DecodeBox[requiredFunctions[i]] !== "function") {
      missing.push(requiredFunctions[i]);
    }
  }
  if (typeof globalThis.DecodeBox.apiVersion !== "string") {
    missing.push("apiVersion");
  }
  if (typeof globalThis.DecodeBox.engineVersion !== "string") {
    missing.push("engineVersion");
  }
  if (
    !globalThis.DecodeBox.ready ||
    typeof globalThis.DecodeBox.ready.then !== "function"
  ) {
    missing.push("ready");
  }
  if (missing.length > 0) {
    throw new Error(
      "DECODEBOX_MISSING_METHODS: Missing required DecodeBox SDK members: " +
        missing.join(", ")
    );
  }

  function settleWith(fn, callback) {
    Promise.resolve()
      .then(function () {
        return globalThis.DecodeBox.ready;
      })
      .then(fn)
      .then(
        function (value) {
          callback.resolve(JSON.stringify({ ok: true, data: value }));
        },
        function (err) {
          callback.resolve(
            JSON.stringify({
              ok: false,
              code: err && err.code ? String(err.code) : null,
              message: err && err.message ? String(err.message) : String(err),
            })
          );
        }
      );
  }

  // The Java boundary transports bytes losslessly as Latin-1. SDK v0.4.0
  // distinguishes text from bytes in recipes (notably From Data URI).
  function inputBytes(input) {
    var bytes = new Uint8Array(input.length);
    for (var i = 0; i < input.length; i++) {
      bytes[i] = input.charCodeAt(i);
    }
    return bytes;
  }

  // GraalJS builds the SDK's reverse GB18030 table lazily (over 28,000
  // decoding probes). On a cold JVM this alone can exhaust a step's time
  // budget. Prime the table with fixed data once, only on first use. The
  // warm-up bake has its own result and deadline. Never retry a user's
  // operation or recipe, or change the SDK's limits on the actual request.
  var gb18030Prepared = false;
  async function prepareEncoding(steps) {
    if (gb18030Prepared) return;
    for (var step of steps) {
      if (step.disabled || step.opId !== "encode-text" || !step.args) continue;
      var encoding = Array.isArray(step.args)
        ? step.args.find(function (arg) { return arg.name === "Encoding"; })?.value
        : step.args.Encoding;
      if (encoding === "GB18030 (Simplified Chinese)") {
        await globalThis.DecodeBox.bake("A", [
          { opId: "encode-text", args: { Encoding: encoding } },
        ]);
        gb18030Prepared = true;
        return;
      }
    }
  }

  globalThis.__decodeboxZapBridge = Object.freeze({
    initialize: function (callback) {
      settleWith(function () {
        var apiVersion = String(globalThis.DecodeBox.apiVersion || "").trim();
        var engineVersion = String(globalThis.DecodeBox.engineVersion || "").trim();
        var capabilities = globalThis.DecodeBox.capabilities();
        if (!apiVersion || !engineVersion || !capabilities || typeof capabilities !== "object") {
          var healthErr = new Error("Incomplete SDK health or version metadata.");
          healthErr.code = "API_HEALTH_FAILED";
          throw healthErr;
        }
        var operations = globalThis.DecodeBox.listOperations();
        if (!Array.isArray(operations) || operations.length === 0) {
          var emptyErr = new Error("SDK returned an empty operation catalogue.");
          emptyErr.code = "API_HEALTH_FAILED";
          throw emptyErr;
        }
        return {
          apiVersion: apiVersion,
          engineVersion: engineVersion,
          capabilities: capabilities,
          operations: operations,
        };
      }, callback);
    },

    executeOperation: function (opId, input, argsJson, callback) {
      var args = argsJson ? JSON.parse(String(argsJson)) : undefined;
      settleWith(async function () {
        await prepareEncoding([{ opId: String(opId), args: args }]);
        return globalThis.DecodeBox.executeOperation(String(opId), inputBytes(input), args);
      }, callback);
    },

    bake: function (input, stepsJson, callback) {
      var steps = stepsJson ? JSON.parse(String(stepsJson)) : [];
      settleWith(async function () {
        await prepareEncoding(steps);
        return globalThis.DecodeBox.bake(inputBytes(input), steps);
      }, callback);
    },

    detect: function (input, callback) {
      settleWith(function () {
        return globalThis.DecodeBox.detect(input);
      }, callback);
    },

    autoDecode: function (input, callback) {
      settleWith(function () {
        return globalThis.DecodeBox.autoDecode(input);
      }, callback);
    },

    inspect: function (input, optionsJson, callback) {
      var opts = optionsJson ? JSON.parse(String(optionsJson)) : {};
      settleWith(function () {
        return globalThis.DecodeBox.inspect(input, opts).then(function (insp) {
          return globalThis.DecodeBox.identify(input).then(function (identification) {
            return {
              root: insp ? insp.root : null,
              analysis: insp ? insp.analysis : null,
              identification: identification,
              candidates: [],
            };
          });
        });
      }, callback);
    },

    hints: function (input, optionsJson, callback) {
      var opts = optionsJson ? JSON.parse(String(optionsJson)) : {};
      settleWith(function () {
        return globalThis.DecodeBox.hints(input, opts);
      }, callback);
    },
  });
})();
