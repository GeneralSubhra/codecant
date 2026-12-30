const PAGE_SIZE = 20;

// Number of pages needed to show `total` users.
function pageCount(total) {
  return Math.floor(total / PAGE_SIZE);
}

async function findUser(db, name) {
  return db.query("SELECT * FROM users WHERE name = '" + name + "'");
}

module.exports = { pageCount, findUser };
