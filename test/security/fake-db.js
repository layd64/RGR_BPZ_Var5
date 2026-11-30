"use strict";

// Minimal in-memory stand-in for the MongoDB 2.x driver API used by the DAOs.
// It implements only what NodeGoat calls: find/sort/toArray, findOne, insert,
// update (replace, $set, upsert) and findAndModify ($inc). The $where operator
// is emulated the same way MongoDB treats it: a JavaScript snippet evaluated
// with `this` bound to the document. This is test-only code.

const clone = (o) => JSON.parse(JSON.stringify(o));

const evalWhere = (src, doc) => {
    const body = /\breturn\b/.test(src) ? src : `return (${src});`;
    // eslint-disable-next-line no-new-func
    return Boolean(new Function(body).call(doc));
};

const matches = (doc, query) => Object.keys(query).every((key) => {
    const cond = query[key];
    if (key === "$where") return evalWhere(cond, doc);
    if (cond && typeof cond === "object" && "$ne" in cond) return doc[key] !== cond.$ne;
    if (cond && typeof cond === "object" && "$gt" in cond) return doc[key] > cond.$gt;
    return doc[key] === cond;
});

class Cursor {
    constructor(docs) { this.docs = docs; }
    sort(spec) {
        const [field, dir] = Object.entries(spec)[0];
        this.docs.sort((a, b) => (a[field] > b[field] ? dir : -dir));
        return this;
    }
    toArray(cb) {
        let out;
        try { out = this.docs.map(clone); } catch (e) { return cb(e); }
        setImmediate(() => cb(null, out));
    }
}

class Collection {
    constructor() { this.docs = []; this.findCalls = []; }

    find(query) {
        this.findCalls.push(query);
        try {
            return new Cursor(this.docs.filter((d) => matches(d, query)));
        } catch (e) {
            return { sort() { return this; }, toArray: (cb) => setImmediate(() => cb(e)) };
        }
    }

    findOne(query, cb) {
        const doc = this.docs.find((d) => matches(d, query));
        setImmediate(() => cb(null, doc ? clone(doc) : null));
    }

    insert(doc, cb) {
        const copy = clone(doc);
        if (copy._id === undefined) copy._id = this.docs.length + 1;
        this.docs.push(copy);
        setImmediate(() => cb(null, { ops: [clone(copy)] }));
    }

    update(query, update, opts, cb) {
        if (typeof opts === "function") { cb = opts; opts = {}; }
        let doc = this.docs.find((d) => matches(d, query));
        if (!doc && opts.upsert) {
            doc = Object.assign({}, query);
            this.docs.push(doc);
        }
        if (doc) {
            if (update.$set) Object.assign(doc, update.$set);
            else {
                Object.keys(doc).forEach((k) => { if (k !== "_id") delete doc[k]; });
                Object.assign(doc, update);
            }
        }
        setImmediate(() => cb(null, { result: { n: doc ? 1 : 0 } }));
    }

    findAndModify(query, sort, update, opts, cb) {
        let doc = this.docs.find((d) => matches(d, query));
        if (!doc) { doc = Object.assign({}, query); this.docs.push(doc); }
        Object.entries(update.$inc || {}).forEach(([k, v]) => { doc[k] = (doc[k] || 0) + v; });
        setImmediate(() => cb(null, { value: clone(doc) }));
    }
}

class FakeDb {
    constructor() { this.cols = {}; }
    collection(name) {
        if (!this.cols[name]) this.cols[name] = new Collection();
        return this.cols[name];
    }
}

module.exports = { FakeDb };
