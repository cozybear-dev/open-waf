// Starts Juice Shop with its database in memory. It writes to the disk for every
// request otherwise, and then mostly waits.
const fs = require('fs')
for (const name of fs.readdirSync('/juice-shop')) {
  if (['data', 'logs', 'ftp', 'i18n', 'uploads'].includes(name)) fs.cpSync('/juice-shop/' + name, '/mem/' + name, { recursive: true })
  else fs.symlinkSync('/juice-shop/' + name, '/mem/' + name)
}
process.chdir('/mem')
process.argv[1] = '/juice-shop/build/app.js'
require('/juice-shop/build/app.js')
