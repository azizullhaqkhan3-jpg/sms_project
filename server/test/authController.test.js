const assert = require("node:assert/strict");
const Module = require("node:module");
const path = require("node:path");
const test = require("node:test");

const controllerPath = path.join(__dirname, "../controllers/authController.js");

function loadAuthController({ nodeEnv, disableLockout }) {
  const previousNodeEnv = process.env.NODE_ENV;
  const previousDisableLockout = process.env.DISABLE_LOGIN_LOCKOUT;

  if (nodeEnv === undefined) {
    delete process.env.NODE_ENV;
  } else {
    process.env.NODE_ENV = nodeEnv;
  }

  if (disableLockout === undefined) {
    delete process.env.DISABLE_LOGIN_LOCKOUT;
  } else {
    process.env.DISABLE_LOGIN_LOCKOUT = disableLockout;
  }

  delete require.cache[controllerPath];
  const originalLoad = Module._load;

  Module._load = function (request, parent, isMain) {
    if (parent && parent.filename === controllerPath) {
      if (request === "bcrypt") {
        return { compare: async () => false };
      }
      if (request === "jsonwebtoken") {
        return { sign: () => "test-token" };
      }
      if (request === "../utils/prisma") {
        return {
          user: {
            findUnique: async () => ({ password: "hashed-password" }),
          },
        };
      }
    }

    return originalLoad.apply(this, arguments);
  };

  try {
    return require(controllerPath);
  } finally {
    Module._load = originalLoad;
    if (previousNodeEnv === undefined) {
      delete process.env.NODE_ENV;
    } else {
      process.env.NODE_ENV = previousNodeEnv;
    }
    if (previousDisableLockout === undefined) {
      delete process.env.DISABLE_LOGIN_LOCKOUT;
    } else {
      process.env.DISABLE_LOGIN_LOCKOUT = previousDisableLockout;
    }
  }
}

function createResponse() {
  return {
    headers: {},
    statusCode: null,
    body: null,
    set(name, value) {
      this.headers[name] = value;
      return this;
    },
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(body) {
      this.body = body;
      return this;
    },
  };
}

async function attemptLogin(login, index) {
  const response = createResponse();
  await login(
    {
      body: { email: "student@example.com", password: `wrong-password-${index}` },
    },
    response
  );
  return response;
}

test("disables progressive lockout only with the explicit development override", async () => {
  const { login } = loadAuthController({
    nodeEnv: "development",
    disableLockout: "true",
  });

  for (let index = 0; index < 6; index += 1) {
    const response = await attemptLogin(login, index);
    assert.equal(response.statusCode, 401);
  }
});

test("keeps progressive lockout enabled in production even when opted out", async () => {
  const { login } = loadAuthController({
    nodeEnv: "production",
    disableLockout: "true",
  });

  assert.equal((await attemptLogin(login, 1)).statusCode, 401);
  assert.equal((await attemptLogin(login, 2)).statusCode, 401);

  const response = await attemptLogin(login, 3);
  assert.equal(response.statusCode, 429);
  assert.equal(response.headers["Retry-After"], "30");
});
