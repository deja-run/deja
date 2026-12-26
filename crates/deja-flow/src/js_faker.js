(function (nextRandom, names) {
  'use strict';
  const { floor, ceil, min: least } = Math;
  const { isArray } = Array;
  const { isFinite: isNumber, MAX_SAFE_INTEGER } = Number;
  const { first, last, cities } = JSON.parse(names);

  const DIGITS = '0123456789';
  const LOWER = 'abcdefghijklmnopqrstuvwxyz';
  const LETTERS = LOWER + LOWER.toUpperCase();
  const HEX = '0123456789abcdef';
  const MAX_LENGTH = 10000;
  const WORDS = (
    'lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor incididunt ut ' +
    'labore et dolore magna aliqua enim ad minim veniam quis nostrud exercitation ullamco laboris ' +
    'nisi aliquip ex ea commodo consequat duis aute irure in reprehenderit voluptate velit esse'
  ).split(' ');
  const STREETS = ['Main Street', 'Oak Avenue', 'Park Road', 'Lake Drive', 'Hill Lane', 'Station Road'];
  const COUNTRIES = ['Brazil', 'Canada', 'France', 'Germany', 'India', 'Japan', 'Kenya', 'Norway', 'Peru', 'Spain'];
  const COMPANIES = ['Group', 'Inc', 'LLC', 'Partners', 'Studio'];

  const int = (options, highest) => {
    const range = typeof options === 'object' && options !== null
      ? options
      : highest === undefined ? { max: options } : { min: options, max: highest };
    const { min = 0, max = MAX_SAFE_INTEGER } = range;
    const from = ceil(min);
    const to = floor(max);
    if (!isNumber(from) || !isNumber(to) || from > to) {
      throw new RangeError('faker: expected numbers with min <= max');
    }
    return least(to, from + floor(nextRandom() * (to - from + 1)));
  };
  const float = (options) => {
    const { min = 0, max = 1, fractionDigits } =
      typeof options === 'object' && options !== null ? options : { max: options };
    if (!isNumber(min) || !isNumber(max) || min > max) {
      throw new RangeError('faker: expected numbers with min <= max');
    }
    const value = min + nextRandom() * (max - min);
    if (fractionDigits === undefined) return value;
    const isInside = (number) => number >= min && number <= max;
    const rounded = +value.toFixed(fractionDigits);
    if (isInside(rounded)) return rounded;
    // The next one inside. If the range is too small for one, the value stays as it is.
    const step = (rounded < min ? 1 : -1) * 10 ** -fractionDigits;
    const next = +(rounded + step).toFixed(fractionDigits);
    return isInside(next) ? next : value;
  };
  const pick = (list) => list[floor(nextRandom() * list.length)];
  // A length is a number, `{min, max}`, or an object that has one of these as `length` or `count`.
  const lengthOf = (options, fallback) => {
    let length = options ?? fallback;
    if (typeof length === 'object') length = length.length ?? length.count ?? length;
    if (typeof length === 'object') length = int(length);
    if (!(length >= 0 && length <= MAX_LENGTH)) {
      throw new RangeError(`faker: the length must be between 0 and ${MAX_LENGTH}`);
    }
    return floor(length);
  };
  const several = (count, make, separator) => {
    let all = '';
    for (let i = 0; i < count; i++) all += (i > 0 ? separator : '') + make();
    return all;
  };
  const text = (alphabet) => (length) => several(lengthOf(length, 1), () => pick(alphabet), '');
  // Fills a pattern: `#` is a digit.
  const fill = (pattern) => [...pattern].map((c) => (c === '#' ? pick(DIGITS) : c)).join('');

  const firstName = () => pick(first);
  const lastName = () => pick(last);
  const fullName = () => `${firstName()} ${lastName()}`;
  const userName = (options, family) => {
    const person = typeof options === 'object' && options !== null
      ? options
      : { firstName: options, lastName: family };
    const plain = (name) => String(name).toLowerCase().replace(/[^a-z0-9]+/g, '');
    return `${plain(person.firstName ?? firstName())}.${plain(person.lastName ?? lastName())}${int(10, 9999)}`;
  };
  // Nobody gets this mail: `example.com` is reserved for examples.
  const email = (options, family) => `${userName(options, family)}@example.com`;
  // 555-0100 to 555-0199 are reserved for fiction.
  const phone = (pattern) => fill(typeof pattern === 'string' ? pattern : `+1-${int(201, 989)}-555-01##`);
  const uuid = () => [8, 4, 0, 0, 12]
    .map((length, i) => {
      if (i === 2) return '4' + text(HEX)(3);
      if (i === 3) return pick('89ab') + text(HEX)(3);
      return text(HEX)(length);
    })
    .join('-');
  const word = () => pick(WORDS);
  const words = (count) => several(lengthOf(count, 3), word, ' ');
  const sentence = (count) => {
    const all = words(count ?? { min: 3, max: 10 });
    return all.charAt(0).toUpperCase() + all.slice(1) + '.';
  };
  const city = () => pick(cities);
  const zipCode = (pattern) => fill(typeof pattern === 'string' ? pattern : '#####');
  const boolean = () => nextRandom() < 0.5;
  const place = {
    city,
    zipCode,
    streetAddress: () => `${int(1, 999)} ${pick(STREETS)}`,
    country: () => pick(COUNTRIES),
  };
  const company = () => `${lastName()} ${pick(COMPANIES)}`;

  return {
    seed: (seed) => {
      if (!isNumber(seed)) throw new TypeError('faker.seed: expected a number');
      nextRandom(seed);
    },
    person: { firstName, lastName, fullName },
    name: { firstName, lastName, fullName, findName: fullName },
    internet: {
      email,
      userName,
      username: userName,
      password: (length) => text(LETTERS + DIGITS)(length ?? 15),
      domainName: () => 'example.com',
      url: () => `https://example.com/${word()}`,
    },
    phone: { number: phone, phoneNumber: phone },
    string: {
      alphanumeric: text(LETTERS + DIGITS),
      alpha: text(LETTERS),
      numeric: text(DIGITS),
      uuid,
    },
    number: { int, float },
    datatype: { number: int, boolean, uuid },
    lorem: {
      word,
      words,
      sentence,
      paragraph: (count) => several(lengthOf(count, 3), () => sentence(), ' '),
    },
    address: place,
    location: place,
    company: { name: company, companyName: company },
    helpers: {
      arrayElement: (list) => {
        if (!isArray(list) || list.length === 0) {
          throw new TypeError('faker.helpers.arrayElement: expected a list with elements');
        }
        return pick(list);
      },
    },
  };
})
