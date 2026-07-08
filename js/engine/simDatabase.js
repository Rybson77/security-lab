/* ============================================================================
   engine/simDatabase.js — a tiny in-memory "database" that stands in for the
   MySQL backend described in the thesis. Pure JS objects held in memory for the
   session (no localStorage/sessionStorage — those may be blocked on file://).

   This is NOT a real SQL engine. It exposes just enough data and helpers for the
   simulated backend handlers (simBackend.js) to produce realistic outcomes.
   ========================================================================== */
var SecurityLab = (window.SecurityLab = window.SecurityLab || {});

(function (SL) {
  'use strict';

  var db = {
    /* users — used by SQLi login bypass and BAC/IDOR account access */
    users: [
      { id: 1, user_id: 1000, username: 'admin',     name: 'Administrátor',  password: 'S3cret!Adm', role: 'admin',    email: 'admin@firma.cz',     phone: '+420 234 567 800', is_active: 1 },
      { id: 2, user_id: 1024, username: 'jan.novak',  name: 'Jan Novák',      password: 'jaro2024',   role: 'customer', email: 'jan.novak@email.cz', phone: '+420 776 123 456', is_active: 1 },
      { id: 3, user_id: 1025, username: 'eva.dvorak', name: 'Eva Dvořáková',  password: 'Q!w2e3r4',   role: 'customer', email: 'eva.d@email.cz',     phone: '+420 603 998 221', is_active: 1 },
      { id: 4, user_id: 1026, username: 'pepa',       name: 'Pepa Novák',     password: 'pepa123',    role: 'editor',   email: 'pepa@eshop.cz',      phone: '+420 605 111 222', is_active: 1 }
    ],

    /* accounts — used by CSRF bank transfer */
    accounts: {
      'jan.novak': { owner: 'Jan Novák', balance: 128400 },
      'utocnik':   { owner: 'Účet útočníka', balance: 0 }
    },

    /* reviews — used by Stored XSS */
    reviews: [
      { id: 1, author: 'petr_k', stars: 5, body: 'Skvělý produkt, rychlé dodání.' },
      { id: 2, author: 'lucie',  stars: 4, body: 'Spokojenost, doporučuji.' }
    ],

    /* messages — used by IDOR API endpoint */
    messages: [
      { id: 87, sender_id: 1024, recipient_id: 1000, body: 'Dobrý den, posílám podklady k faktuře.' },
      { id: 88, sender_id: 1025, recipient_id: 1000, body: 'Moje nové heslo do systému je jaro2025.' }
    ],

    /* products — used by DoS asymmetric search; we only store the COUNT */
    productCount: 482133,

    /* the victim's active session, "stored" only inside the browser */
    session: {
      cookie: 'PHPSESSID=8f3b2a9c1d7e4506',
      httpOnly: false,           // toggled by the XSS HttpOnly fix
      sameSite: 'None',          // toggled by the CSRF SameSite fix
      user_id: 1024,             // the logged-in victim (jan.novak)
      role: 'customer'
    }
  };

  SL.db = {
    /* a fresh, deep-ish copy so simulations never mutate the canonical data */
    state: db,

    findUserByUsername: function (uname) {
      return db.users.filter(function (u) { return u.username === uname; })[0] || null;
    },
    findUserByUserId: function (uid) {
      return db.users.filter(function (u) { return u.user_id === Number(uid); })[0] || null;
    },
    findMessage: function (id) {
      return db.messages.filter(function (m) { return m.id === Number(id); })[0] || null;
    },
    account: function (name) { return db.accounts[name]; }
  };
})(SecurityLab);
