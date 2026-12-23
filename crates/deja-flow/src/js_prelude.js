(function (log, send) {
  'use strict';
  const { stringify, parse } = JSON;
  const text = String;
  const { keys, defineProperty, setPrototypeOf } = Object;

  const show = (value) => {
    if (typeof value === 'object' && value !== null && !(value instanceof Error)) {
      try {
        const json = stringify(value);
        if (json !== undefined) return json;
      } catch (_) {}
    }
    return text(value);
  };
  const print = (...values) => log(values.map(show).join(' '));

  const requestWith = (fixedMethod) => (url, options) => {
    const { method, headers, body, multipartForm } = options ?? {};
    if (typeof url !== 'string') throw new TypeError('http: the URL must be a string');
    if (multipartForm !== undefined) throw new Error('http: multipartForm is not supported');
    if (body != null && typeof body !== 'string') {
      throw new TypeError('http: the body must be a string; use JSON.stringify for objects');
    }
    const pairs = [];
    for (const name of keys(headers ?? {})) {
      if (headers[name] != null) pairs.push(name, text(headers[name]));
    }
    return send(fixedMethod ?? text(method ?? 'GET'), url, body ?? undefined, ...pairs);
  };

  const globals = {
    json: (value) => parse(value),
    relativePoint: (x, y) => `${Math.ceil(x * 100)}%,${Math.ceil(y * 100)}%`,
    console: { log: print, info: print, warn: print, error: print, debug: print },
    http: {
      get: requestWith('GET'),
      post: requestWith('POST'),
      put: requestWith('PUT'),
      delete: requestWith('DELETE'),
      request: requestWith(undefined),
    },
  };
  for (const name of keys(globals)) {
    defineProperty(globalThis, name, { value: globals[name], writable: true, configurable: true });
  }
  // Like in Maestro, a variable that does not exist is `undefined` instead of an error.
  setPrototypeOf(globalThis, new Proxy(Object.prototype, { has: () => true }));
})
