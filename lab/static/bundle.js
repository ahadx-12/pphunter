// Simulated library bundle with version markers
// js_analyzer should detect: lodash@4.17.11, jquery@3.3.1

var _ = (function() {
  var lodash = {};
  _.VERSION = '4.17.11';
  lodash.merge = function(obj, src) {
    for (var key in src) {
      if (typeof src[key] === 'object' && src[key] !== null) {
        obj[key] = obj[key] || {};
        lodash.merge(obj[key], src[key]);
      } else {
        obj[key] = src[key];
      }
    }
    return obj;
  };
  return lodash;
})();

var jQuery = (function() {
  var jq = function(sel) { return document.querySelectorAll(sel); };
  jQuery.fn.jquery = '3.3.1';
  jq.extend = function(deep, target, src) {
    if (typeof deep !== 'boolean') { src = target; target = deep; }
    for (var key in src) {
      target[key] = src[key];
    }
    return target;
  };
  return jq;
})();

// GraphQL operation strings baked into bundle (for graphql_recon Level 1)
var GET_USER_QUERY = "\n  query GetUser($id: ID!) {\n    user(id: $id) {\n      id\n      email\n      role\n    }\n  }\n";
var GET_USERS_QUERY = "\n  query GetUsers {\n    users {\n      id\n      name\n    }\n  }\n";
var UPDATE_USER_MUTATION = "\n  mutation UpdateUser($id: ID!, $role: String!) {\n    updateUser(id: $id, role: $role) {\n      id\n      role\n    }\n  }\n";

// --- Gadget sink patterns (for dom_sink_scanner) ---
// innerHTML sink: element.innerHTML = config.htmlContent
var container = document.getElementById('content');
if (container) {
  container.innerHTML = config.htmlContent || '<p>Default content</p>';
}

// transport_url sink: script.src = config.transport_url
if (config.transport_url) {
  var scriptEl = document.createElement('script');
  scriptEl.src = config.transport_url;
  document.body.appendChild(scriptEl);
}

// --- Secret API path (for endpoint_enumerator js_bundle method) ---
var SECRET_API = "/api/secret";

// --- DOMPurify simulation (for sanitizer_bypass) ---
var DOMPurify = (function() {
  return {
    VERSION: '3.0.8',
    sanitize: function(html, config) {
      var clean = html.replace(/<script/gi, '');
      var safeForTemplates = config && config.SAFE_FOR_TEMPLATES;
      // CVE-2024-45801 pattern: reads Object.prototype.after when SAFE_FOR_TEMPLATES is set
      if (safeForTemplates && Object.prototype.after) {
        return clean + Object.prototype.after();
      }
      return clean;
    }
  };
})();
