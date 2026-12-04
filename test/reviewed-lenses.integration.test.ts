import request from 'supertest';
import express from 'express';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { FocusingManagerRouter } from '../src/routes/routes';

const app = express().use(FocusingManagerRouter);
const bytes = '{"payload":"synthetic","signature":"example"}';
const id = createHash('sha256').update(bytes).digest('hex');
const route = '/v1/reviewed-lenses/';
const original = process.env.REVIEWED_LENS_DIR;
let directory: string;
beforeAll(async () => { directory = await mkdtemp(join(tmpdir(), 'reviewed-lens-')); });
afterAll(async () => {
  if (original === undefined) delete process.env.REVIEWED_LENS_DIR;
  else process.env.REVIEWED_LENS_DIR = original;
  await rm(directory, { recursive: true, force: true });
});

test('enables opt-in access to the exact bytes and honors withdrawal', async () => {
  delete process.env.REVIEWED_LENS_DIR;
  await request(app).get(route + id).expect(404);
  process.env.REVIEWED_LENS_DIR = directory;
  await request(app).get(route + 'invalid').expect(404);
  await writeFile(join(directory, id + '.json'), bytes);
  const served = await request(app).get(route + id).expect('Cache-Control', 'no-store').expect(200);
  expect(served.text).toBe(bytes);
  await writeFile(join(directory, id + '.json'), bytes + ' ');
  await request(app).get(route + id).expect(404);
  await rm(join(directory, id + '.json'));
  await request(app).get(route + id).expect(404);
});
