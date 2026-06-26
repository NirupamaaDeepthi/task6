const config = require("./config");
const { createApp } = require("./app");

const app = createApp();

app.listen(config.port, () => {
  console.log(`Secure auth API listening on http://localhost:${config.port}`);
});
