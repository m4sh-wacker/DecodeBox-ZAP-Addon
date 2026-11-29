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

  function toInputBytes(javaBytes) {
    if (javaBytes == null || javaBytes.length === 0) {
      return new Uint8Array(0);
    }
    var bytes = new Uint8Array(javaBytes.length);
    bytes.set(javaBytes);
    return bytes;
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

    executeOperation: function (opId, javaBytes, argsJson, callback) {
      var args = argsJson ? JSON.parse(String(argsJson)) : undefined;
      var input = toInputBytes(javaBytes);
      settleWith(function () {
        return globalThis.DecodeBox.executeOperation(String(opId), input, args);
      }, callback);
    },

    bake: function (javaBytes, stepsJson, callback) {
      var steps = stepsJson ? JSON.parse(String(stepsJson)) : [];
      var input = toInputBytes(javaBytes);
      settleWith(function () {
        return globalThis.DecodeBox.bake(input, steps);
      }, callback);
    },

    detect: function (javaBytes, callback) {
      var input = toInputBytes(javaBytes);
      settleWith(function () {
        return globalThis.DecodeBox.detect(input);
      }, callback);
    },

    autoDecode: function (javaBytes, callback) {
      var input = toInputBytes(javaBytes);
      settleWith(function () {
        return globalThis.DecodeBox.autoDecode(input);
      }, callback);
    },

    inspect: function (javaBytes, optionsJson, callback) {
      var opts = optionsJson ? JSON.parse(String(optionsJson)) : {};
      var input = toInputBytes(javaBytes);
      settleWith(function () {
        var inspectPromise =
          typeof globalThis.DecodeBox.inspect === "function"
            ? globalThis.DecodeBox.inspect(input, opts)
            : globalThis.DecodeBox.autoDecode(input, opts.decode).then(function (root) {
                if (typeof globalThis.DecodeBox.analyse === "function") {
                  return globalThis.DecodeBox.analyse(input, opts.analyse).then(function (analysis) {
                    return { root: root, analysis: analysis };
                  });
                }
                return { root: root, analysis: null };
              });

        return inspectPromise.then(function (insp) {
          var idPromise =
            typeof globalThis.DecodeBox.identify === "function"
              ? globalThis.DecodeBox.identify(input)
              : Promise.resolve(null);

          return idPromise.then(function (identification) {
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

    hints: function (javaBytes, optionsJson, callback) {
      var opts = optionsJson ? JSON.parse(String(optionsJson)) : {};
      var input = toInputBytes(javaBytes);
      settleWith(function () {
        if (typeof globalThis.DecodeBox.hints !== "function") {
          return {
            flags: [],
            hints: [],
            layers: 0,
            truncated: false,
            durationMs: 0,
          };
        }
        return globalThis.DecodeBox.hints(input, opts);
      }, callback);
    },
  });
})();
