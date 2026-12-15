if (process.env.NODE_ENV === "production") {
  throw new Error("The development server cannot run with NODE_ENV=production");
}

process.env.NODE_ENV = "development";
process.env.DISABLE_LOGIN_LOCKOUT = "true";

require("./server");
