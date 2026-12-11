import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';
import { WebSocket, WebSocketServer } from 'ws';
import {
  applyGeofenceStopDetection,
  evaluateScheduleChangeNotifications,
  evaluateTripNotifications,
} from './server/notifications.ts';
import {
  constantTimeStringEquals,
  createEmptyState,
  createTrichySeedState,
  DEFAULT_NOTIFICATION_SETTINGS,
  DEMO_DRIVER_ID,
  getDemoDriverProfile,
  getPublicTransitPayload,
  getTodayDateString,
  hashPassword,
  initServerStore,
  sanitizeDriverForAdminOrSelf,
  saveServerStore,
  verifyPasswordHash,
} from './server/store.ts';
import type { ServerStoreState } from './server/store.ts';
import { isMongoConnected } from './server/mongo.ts';
import type {
  Bus,
  BusRoute,
  Driver,
  NotificationSettings,
  PassengerNotification,
  PassengerSubscription,
  Schedule,
  ServiceAlert,
  Stop,
  Trip,
  TripStatus,
} from './src/types/transit.ts';

interface AuthPayload {
  role: 'admin' | 'driver';
  sub: string;
  exp: number;
}

interface AuthedRequest extends Request {
  auth?: AuthPayload;
}

const PORT = Number(process.env.PORT || 3000);
const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

let store: ServerStoreState;

let saveTimer: NodeJS.Timeout | null = null;
function scheduleSave() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    saveServerStore(store);
  }, 800);
}

function signToken(payload: Omit<AuthPayload, 'exp'>, ttlMs = 1000 * 60 * 60 * 12): string {
  const full: AuthPayload = {
    ...payload,
    exp: Date.now() + ttlMs,
  };
  const encoded = Buffer.from(JSON.stringify(full)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyToken(token: string | undefined | null): AuthPayload | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;

  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const parsed = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf8')
    ) as AuthPayload;
    if (!parsed.role || !parsed.sub || typeof parsed.exp !== 'number') return null;
    if (Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function extractBearer(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  return header.slice(7).trim();
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction) {
  const auth = verifyToken(extractBearer(req));
  if (!auth || auth.role !== 'admin') {
    res.status(401).json({ error: 'Administrator authentication required.' });
    return;
  }
  req.auth = auth;
  next();
}

function requireDriver(req: AuthedRequest, res: Response, next: NextFunction) {
  const auth = verifyToken(extractBearer(req));
  if (!auth || auth.role !== 'driver') {
    res.status(401).json({ error: 'Driver authentication required.' });
    return;
  }
  req.auth = auth;
  next();
}

function isValidCoordinates(lat: unknown, lng: unknown): boolean {
  return (
    typeof lat === 'number' &&
    typeof lng === 'number' &&
    Number.isFinite(lat) &&
    Number.isFinite(lng) &&
    lat >= -90 &&
    lat <= 90 &&
    lng >= -180 &&
    lng <= 180
  );
}

function applyDriverGpsUpdate(
  trip: Trip,
  payload: {
    lat: number;
    lng: number;
    accuracyMeters?: number;
    speedKmh?: number;
    heading?: number | null;
  }
): Trip {
  const route = store.routes.find((r) => r.id === trip.routeId);
  const snapped = applyGeofenceStopDetection(
    trip,
    payload.lat,
    payload.lng,
    route,
    store.stops,
    store.notificationSettings
  );

  const nextStatus: TripStatus =
    trip.status === 'Scheduled' ? 'In Progress' : trip.status;

  return {
    ...trip,
    status: nextStatus,
    gpsSharingActive: true,
    coords: {
      lat: Number(payload.lat.toFixed(6)),
      lng: Number(payload.lng.toFixed(6)),
    },
    accuracyMeters:
      typeof payload.accuracyMeters === 'number' &&
      Number.isFinite(payload.accuracyMeters)
        ? Math.round(payload.accuracyMeters)
        : trip.accuracyMeters,
    speedKmh:
      typeof payload.speedKmh === 'number' && Number.isFinite(payload.speedKmh)
        ? Math.max(0, Number(payload.speedKmh.toFixed(1)))
        : trip.speedKmh,
    heading:
      typeof payload.heading === 'number' && Number.isFinite(payload.heading)
        ? Math.round(payload.heading)
        : null,
    currentStopIndex: snapped.offCorridor
      ? trip.currentStopIndex
      : snapped.currentStopIndex,
    progressToNextStop: snapped.offCorridor
      ? trip.progressToNextStop
      : snapped.progressToNextStop,
    offCorridor: snapped.offCorridor,
    reachedStopIndices: snapped.reachedStopIndices,
    pendingStopCandidate: snapped.pendingStopCandidate,
    gpsSource: 'device_gps',
    gpsUpdatedAt: Date.now(),
    lastGpsUpdated: 'Just now',
  };
}

function isValidClientId(clientId: unknown): clientId is string {
  return (
    typeof clientId === 'string' &&
    clientId.trim().length >= 8 &&
    clientId.trim().length <= 128
  );
}

async function startServer() {
  store = await initServerStore();
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      stack: 'MERN',
      database: isMongoConnected() ? 'mongodb' : 'json-fallback',
    });
  });

  const server = http.createServer(app);
  const wss = new WebSocketServer({ server, path: '/ws' });

  const socketDrivers = new WeakMap<WebSocket, string>();
  const socketPassengers = new WeakMap<WebSocket, string>();
  const socketAdmins = new WeakSet<WebSocket>();

  function broadcast(message: unknown) {
    const raw = JSON.stringify(message);
    for (const client of wss.clients) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(raw);
      }
    }
  }

  function broadcastFullSync() {
    broadcast({
      type: 'state:sync',
      payload: getPublicTransitPayload(store),
    });
  }

  function emitPassengerNotification(notif: PassengerNotification) {
    const passengerMsg = JSON.stringify({
      type: 'passenger:notification',
      notification: notif,
    });
    const adminMsg = JSON.stringify({
      type: 'admin:notification_logged',
      notification: notif,
    });
    for (const client of wss.clients) {
      if (client.readyState !== WebSocket.OPEN) continue;
      const clientPassengerId = socketPassengers.get(client);
      if (clientPassengerId && clientPassengerId === notif.passengerClientId) {
        client.send(passengerMsg);
      }
      if (socketAdmins.has(client)) {
        client.send(adminMsg);
      }
    }
  }

  wss.on('connection', (ws) => {
    ws.send(
      JSON.stringify({
        type: 'state:sync',
        payload: getPublicTransitPayload(store),
      })
    );

    ws.on('message', (data) => {
      try {
        const msg = JSON.parse(String(data)) as {
          type?: string;
          token?: string;
          passengerClientId?: string;
          tripId?: string;
          lat?: number;
          lng?: number;
          accuracyMeters?: number;
          speedKmh?: number;
          heading?: number | null;
        };

        if (msg.type === 'passenger:register') {
          if (isValidClientId(msg.passengerClientId)) {
            socketPassengers.set(ws, msg.passengerClientId.trim());
            ws.send(
              JSON.stringify({
                type: 'passenger:registered',
                passengerClientId: msg.passengerClientId.trim(),
              })
            );
          }
          return;
        }

        if (msg.type === 'admin:auth') {
          const auth = verifyToken(msg.token);
          if (auth && auth.role === 'admin') {
            socketAdmins.add(ws);
          }
          return;
        }

        if (msg.type === 'driver:auth') {
          const auth = verifyToken(msg.token);
          if (auth && auth.role === 'driver') {
            socketDrivers.set(ws, auth.sub);
            ws.send(JSON.stringify({ type: 'driver:authed', driverId: auth.sub }));
          } else {
            ws.send(JSON.stringify({ type: 'error', error: 'Invalid driver token.' }));
          }
          return;
        }

        if (msg.type === 'driver:gps') {
          const driverId = socketDrivers.get(ws);
          if (!driverId) {
            ws.send(
              JSON.stringify({ type: 'error', error: 'Authenticate socket first.' })
            );
            return;
          }
          if (!msg.tripId || !isValidCoordinates(msg.lat, msg.lng)) {
            return;
          }
          const idx = store.trips.findIndex((t) => t.id === msg.tripId);
          if (idx === -1) return;
          const trip = store.trips[idx];
          if (trip.driverId !== driverId) return;
          if (trip.status === 'Completed' || trip.status === 'Cancelled') return;

          const updated = applyDriverGpsUpdate(trip, {
            lat: msg.lat as number,
            lng: msg.lng as number,
            accuracyMeters: msg.accuracyMeters,
            speedKmh: msg.speedKmh,
            heading: msg.heading,
          });
          store.trips[idx] = updated;
          const emitted = evaluateTripNotifications(
            updated,
            store,
            emitPassengerNotification,
            { triggerReason: 'gps_update' }
          );
          if (emitted.length > 0) {
            saveServerStore(store);
          } else {
            scheduleSave();
          }
          broadcast({ type: 'trip:updated', trip: updated });
        }
      } catch {
        // Ignore malformed socket frames
      }
    });
  });

  // Public Transit State
  app.get('/api/transit', (_req, res) => {
    res.json(getPublicTransitPayload(store));
  });

  // Scoped Passenger Smart Arrival Alert Subscriptions & Notifications
  app.get('/api/passenger/subscriptions', (req, res) => {
    const clientId = req.query.clientId;
    if (!isValidClientId(clientId)) {
      res.status(400).json({ error: 'Valid clientId is required.' });
      return;
    }
    const items = store.passengerSubscriptions.filter(
      (s) => s.passengerClientId === clientId && s.active
    );
    res.json({ subscriptions: items });
  });

  app.post('/api/passenger/subscriptions', (req, res) => {
    const {
      passengerClientId,
      tripId,
      scheduleId,
      routeId,
      boardingStopId,
      destinationStopId,
      walkTimeMinutes,
    } = req.body as {
      passengerClientId?: string;
      tripId?: string;
      scheduleId?: string;
      routeId?: string;
      boardingStopId?: string;
      destinationStopId?: string;
      walkTimeMinutes?: number;
    };

    if (!isValidClientId(passengerClientId)) {
      res.status(400).json({ error: 'Valid passengerClientId is required.' });
      return;
    }
    if (!scheduleId || !routeId || !boardingStopId) {
      res.status(400).json({
        error: 'scheduleId, routeId, and boardingStopId are required.',
      });
      return;
    }

    const route = store.routes.find((r) => r.id === routeId);
    const schedule = store.schedules.find((s) => s.id === scheduleId);
    if (!route || !schedule) {
      res.status(404).json({ error: 'Route or schedule not found.' });
      return;
    }

    const boardingItem = route.stopSequence.find((s) => s.stopId === boardingStopId);
    if (!boardingItem) {
      res.status(400).json({ error: 'Boarding stop is not on this route.' });
      return;
    }

    const cleanWalk =
      typeof walkTimeMinutes === 'number' && Number.isFinite(walkTimeMinutes)
        ? Math.max(1, Math.min(60, Math.round(walkTimeMinutes)))
        : 5;

    const existing = store.passengerSubscriptions.find(
      (s) =>
        s.active &&
        s.passengerClientId === passengerClientId &&
        s.scheduleId === scheduleId &&
        s.boardingStopId === boardingStopId
    );

    const scheduleKey = `${schedule.departureTime}|${boardingItem.offsetMinutes}|${schedule.status}`;
    let sub: PassengerSubscription;

    if (existing) {
      existing.walkTimeMinutes = cleanWalk;
      existing.destinationStopId = destinationStopId || existing.destinationStopId;
      existing.tripId = tripId || existing.tripId;
      existing.lastNotifiedScheduleKey = scheduleKey;
      sub = existing;
    } else {
      sub = {
        id: `sub-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        passengerClientId: passengerClientId.trim(),
        tripId: tripId || undefined,
        scheduleId,
        routeId,
        boardingStopId,
        destinationStopId: destinationStopId || undefined,
        walkTimeMinutes: cleanWalk,
        active: true,
        notifiedEvents: [],
        lastNotifiedScheduleKey: scheduleKey,
        createdAt: new Date().toISOString(),
      };
      store.passengerSubscriptions.push(sub);
    }

    // Immediately evaluate against active trip state so approaching/started buses notify promptly
    const activeTrip =
      (sub.tripId ? store.trips.find((t) => t.id === sub.tripId) : undefined) ||
      store.trips.find((t) => t.scheduleId === scheduleId && t.status !== 'Completed');

    if (activeTrip) {
      evaluateTripNotifications(activeTrip, store, emitPassengerNotification, {
        triggerReason: 'subscription_created',
        targetSubscriptionId: sub.id,
      });
    }

    saveServerStore(store);
    res.json({ subscription: sub });
  });

  app.delete('/api/passenger/subscriptions/:id', (req, res) => {
    const clientId = req.query.clientId;
    if (!isValidClientId(clientId)) {
      res.status(400).json({ error: 'Valid clientId is required.' });
      return;
    }
    const sub = store.passengerSubscriptions.find(
      (s) => s.id === req.params.id && s.passengerClientId === clientId
    );
    if (!sub) {
      res.status(404).json({ error: 'Subscription not found.' });
      return;
    }
    sub.active = false;
    saveServerStore(store);
    res.json({ ok: true });
  });

  app.get('/api/passenger/notifications', (req, res) => {
    const clientId = req.query.clientId;
    if (!isValidClientId(clientId)) {
      res.status(400).json({ error: 'Valid clientId is required.' });
      return;
    }
    const items = store.passengerNotifications.filter(
      (n) => n.passengerClientId === clientId
    );
    res.json({ notifications: items });
  });

  app.patch('/api/passenger/notifications/:id/read', (req, res) => {
    const { passengerClientId } = req.body as { passengerClientId?: string };
    if (!isValidClientId(passengerClientId)) {
      res.status(400).json({ error: 'Valid passengerClientId is required.' });
      return;
    }
    const notif = store.passengerNotifications.find(
      (n) => n.id === req.params.id && n.passengerClientId === passengerClientId
    );
    if (!notif) {
      res.status(404).json({ error: 'Notification not found.' });
      return;
    }
    notif.read = true;
    saveServerStore(store);
    res.json({ ok: true });
  });

  // Admin Auth Status, Demo Login, One-Time Claim, and Login
  app.get('/api/auth/admin/status', (_req, res) => {
    const configuredViaEnv = Boolean(process.env.ADMIN_PASSCODE?.trim());
    const claimed = Boolean(store.adminPasswordHash);
    const demoAvailable =
      !configuredViaEnv && process.env.DISABLE_DEMO_ACCOUNTS !== 'true';
    res.json({ configuredViaEnv, claimed, demoAvailable });
  });

  app.post('/api/auth/admin/demo', (_req, res) => {
    if (
      process.env.ADMIN_PASSCODE?.trim() ||
      process.env.DISABLE_DEMO_ACCOUNTS === 'true'
    ) {
      res.status(403).json({
        error: 'Demo Administrator login is disabled when a custom secret is configured.',
      });
      return;
    }
    const token = signToken({ role: 'admin', sub: 'demo-admin' });
    res.json({ token, profile: store.adminProfile });
  });

  app.post('/api/auth/admin/claim', (req, res) => {
    const envPasscode = process.env.ADMIN_PASSCODE?.trim();
    if (envPasscode || store.adminPasswordHash) {
      res.status(409).json({
        error: 'Administrator password is already configured. Please sign in.',
      });
      return;
    }

    const { email, password } = req.body as { email?: string; password?: string };
    if (typeof password !== 'string' || password.length < 6) {
      res.status(400).json({
        error: 'Choose an administrator password of at least 6 characters.',
      });
      return;
    }

    if (typeof email === 'string' && email.trim().includes('@')) {
      store.adminProfile.email = email.trim().toLowerCase();
    }
    store.adminPasswordHash = hashPassword(password);
    saveServerStore(store);

    const token = signToken({ role: 'admin', sub: 'admin' });
    res.json({ token, profile: store.adminProfile });
  });

  app.post('/api/auth/admin/login', (req, res) => {
    const { email, password } = req.body as { email?: string; password?: string };
    if (typeof email !== 'string' || typeof password !== 'string') {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const cleanEmail = email.trim().toLowerCase();
    const validEmail =
      cleanEmail === store.adminProfile.email.toLowerCase() ||
      cleanEmail === 'admin@smarttrack.local' ||
      cleanEmail === 'admin';

    if (!validEmail) {
      res.status(401).json({ error: 'Invalid administrator credentials.' });
      return;
    }

    const envPasscode = process.env.ADMIN_PASSCODE?.trim();
    let ok = false;
    if (envPasscode) {
      ok = constantTimeStringEquals(password, envPasscode);
    } else if (store.adminPasswordHash) {
      ok = verifyPasswordHash(password, store.adminPasswordHash);
    } else {
      res.status(409).json({
        error: 'Administrator password is not set up yet. Complete first-run setup.',
      });
      return;
    }

    if (!ok) {
      res.status(401).json({ error: 'Invalid administrator credentials.' });
      return;
    }

    const token = signToken({ role: 'admin', sub: 'admin' });
    res.json({ token, profile: store.adminProfile });
  });

  // Driver Auth Status, One-Time Claim, and Login
  app.post('/api/auth/driver/status', (req, res) => {
    const { username } = req.body as { username?: string };
    if (typeof username !== 'string' || !username.trim()) {
      res.status(400).json({ error: 'Driver Employee ID is required.' });
      return;
    }
    const clean = username.trim().toLowerCase();
    const match = store.drivers.find(
      (d) =>
        d.username.toLowerCase() === clean ||
        d.employeeId.toLowerCase() === clean
    );
    if (!match) {
      res.json({ exists: false, claimed: false });
      return;
    }
    res.json({
      exists: true,
      claimed: Boolean(match.passwordHash),
      employeeId: match.employeeId,
      name: match.name,
    });
  });

  app.post('/api/auth/driver/claim', (req, res) => {
    const { username, password } = req.body as {
      username?: string;
      password?: string;
    };
    if (typeof username !== 'string' || typeof password !== 'string') {
      res.status(400).json({ error: 'Driver ID and password are required.' });
      return;
    }
    if (password.length < 6) {
      res
        .status(400)
        .json({ error: 'Password must be at least 6 characters long.' });
      return;
    }

    const clean = username.trim().toLowerCase();
    const match = store.drivers.find(
      (d) =>
        d.username.toLowerCase() === clean ||
        d.employeeId.toLowerCase() === clean
    );
    if (!match) {
      res.status(404).json({ error: 'Driver Employee ID not found.' });
      return;
    }
    if (match.passwordHash) {
      res.status(409).json({
        error: 'Driver password is already set. Please sign in with your password.',
      });
      return;
    }

    match.passwordHash = hashPassword(password);
    saveServerStore(store);

    const token = signToken({ role: 'driver', sub: match.id });
    res.json({ token, driver: sanitizeDriverForAdminOrSelf(match) });
  });

  app.post('/api/auth/driver/login', (req, res) => {
    const { username, password } = req.body as {
      username?: string;
      password?: string;
    };
    if (typeof username !== 'string' || typeof password !== 'string') {
      res.status(400).json({ error: 'Driver ID and password are required.' });
      return;
    }

    const clean = username.trim().toLowerCase();
    const match = store.drivers.find(
      (d) =>
        d.username.toLowerCase() === clean ||
        d.employeeId.toLowerCase() === clean
    );

    if (!match) {
      res.status(401).json({ error: 'Invalid Driver ID or password.' });
      return;
    }
    if (!match.passwordHash) {
      res.status(409).json({
        error: 'First-time sign in: please set your driver password first.',
        needsClaim: true,
      });
      return;
    }
    if (!verifyPasswordHash(password, match.passwordHash)) {
      res.status(401).json({ error: 'Invalid Driver ID or password.' });
      return;
    }

    const token = signToken({ role: 'driver', sub: match.id });
    res.json({ token, driver: sanitizeDriverForAdminOrSelf(match) });
  });

  app.post('/api/auth/driver/demo', (_req, res) => {
    if (process.env.DISABLE_DEMO_ACCOUNTS === 'true') {
      res.status(403).json({ error: 'Demo Driver login is disabled.' });
      return;
    }
    const token = signToken({ role: 'driver', sub: DEMO_DRIVER_ID });
    res.json({ token, driver: getDemoDriverProfile(store) });
  });

  // Driver Authenticated Routes
  app.get('/api/driver/me', requireDriver, (req: AuthedRequest, res) => {
    if (req.auth?.sub === DEMO_DRIVER_ID) {
      res.json({ driver: getDemoDriverProfile(store) });
      return;
    }
    const driver = store.drivers.find((d) => d.id === req.auth?.sub);
    if (!driver) {
      res.status(404).json({ error: 'Driver not found.' });
      return;
    }
    res.json({ driver: sanitizeDriverForAdminOrSelf(driver) });
  });

  app.patch('/api/driver/me', requireDriver, (req: AuthedRequest, res) => {
    const { phone } = req.body as { phone?: string };
    if (req.auth?.sub === DEMO_DRIVER_ID) {
      if (typeof phone === 'string' && phone.trim().length >= 6) {
        store.demoDriverPhone = phone.trim().slice(0, 32);
        saveServerStore(store);
      }
      res.json({ driver: getDemoDriverProfile(store) });
      return;
    }
    const driver = store.drivers.find((d) => d.id === req.auth?.sub);
    if (!driver) {
      res.status(404).json({ error: 'Driver not found.' });
      return;
    }
    if (typeof phone === 'string' && phone.trim().length >= 6) {
      driver.phone = phone.trim().slice(0, 32);
      saveServerStore(store);
    }
    res.json({ driver: sanitizeDriverForAdminOrSelf(driver) });
  });

  app.post('/api/driver/trips/:tripId/start', requireDriver, (req: AuthedRequest, res) => {
    const idx = store.trips.findIndex((t) => t.id === req.params.tripId);
    if (idx === -1) {
      res.status(404).json({ error: 'Trip not found.' });
      return;
    }
    const trip = store.trips[idx];
    if (trip.driverId !== req.auth?.sub) {
      res.status(403).json({ error: 'Not assigned to this trip.' });
      return;
    }

    const { coords, accuracyMeters, speedKmh, heading } = req.body as {
      coords?: { lat: number; lng: number };
      accuracyMeters?: number;
      speedKmh?: number;
      heading?: number | null;
    };

    const nowTime = new Date().toLocaleTimeString('en-GB', {
      hour: '2-digit',
      minute: '2-digit',
    });

    const route = store.routes.find((r) => r.id === trip.routeId);
    const originStop = route
      ? store.stops.find((s) => s.id === route.originStopId)
      : undefined;

    let updated: Trip = {
      ...trip,
      status: 'In Progress',
      gpsSharingActive: true,
      currentStopIndex: 0,
      progressToNextStop: 0,
      reachedStopIndices: [0],
      pendingStopCandidate: undefined,
      startedAt: nowTime,
      date: getTodayDateString(),
      gpsSource: coords && isValidCoordinates(coords.lat, coords.lng) ? 'device_gps' : 'dispatch',
      gpsUpdatedAt: Date.now(),
      lastGpsUpdated:
        coords && isValidCoordinates(coords.lat, coords.lng)
          ? 'Just now'
          : 'Trip started (awaiting GPS fix)',
      coords:
        coords && isValidCoordinates(coords.lat, coords.lng)
          ? {
              lat: Number(coords.lat.toFixed(6)),
              lng: Number(coords.lng.toFixed(6)),
            }
          : originStop
            ? { lat: originStop.lat, lng: originStop.lng }
            : trip.coords,
    };

    if (coords && isValidCoordinates(coords.lat, coords.lng)) {
      updated = applyDriverGpsUpdate(updated, {
        lat: coords.lat,
        lng: coords.lng,
        accuracyMeters,
        speedKmh,
        heading,
      });
    }

    store.trips[idx] = updated;
    evaluateTripNotifications(updated, store, emitPassengerNotification, {
      triggerReason: 'trip_started',
    });
    saveServerStore(store);
    broadcast({ type: 'trip:updated', trip: updated });
    res.json({ trip: updated });
  });

  app.post('/api/driver/trips/:tripId/end', requireDriver, (req: AuthedRequest, res) => {
    const idx = store.trips.findIndex((t) => t.id === req.params.tripId);
    if (idx === -1) {
      res.status(404).json({ error: 'Trip not found.' });
      return;
    }
    const trip = store.trips[idx];
    if (trip.driverId !== req.auth?.sub) {
      res.status(403).json({ error: 'Not assigned to this trip.' });
      return;
    }

    const nowTime = new Date().toLocaleTimeString('en-GB', {
      hour: '2-digit',
      minute: '2-digit',
    });
    const route = store.routes.find((r) => r.id === trip.routeId);
    const lastIdx = route
      ? Math.max(0, route.stopSequence.length - 1)
      : trip.currentStopIndex;

    const updated: Trip = {
      ...trip,
      status: 'Completed',
      gpsSharingActive: false,
      currentStopIndex: lastIdx,
      progressToNextStop: 1,
      endedAt: nowTime,
      gpsUpdatedAt: Date.now(),
      lastGpsUpdated: 'Trip ended',
    };

    store.trips[idx] = updated;
    evaluateTripNotifications(updated, store, emitPassengerNotification, {
      triggerReason: 'trip_completed',
    });
    saveServerStore(store);
    broadcast({ type: 'trip:updated', trip: updated });
    res.json({ trip: updated });
  });

  app.post(
    '/api/driver/trips/:tripId/gps-toggle',
    requireDriver,
    (req: AuthedRequest, res) => {
      const idx = store.trips.findIndex((t) => t.id === req.params.tripId);
      if (idx === -1) {
        res.status(404).json({ error: 'Trip not found.' });
        return;
      }
      const trip = store.trips[idx];
      if (trip.driverId !== req.auth?.sub) {
        res.status(403).json({ error: 'Not assigned to this trip.' });
        return;
      }

      const { active, coords, accuracyMeters, speedKmh, heading } = req.body as {
        active?: boolean;
        coords?: { lat: number; lng: number };
        accuracyMeters?: number;
        speedKmh?: number;
        heading?: number | null;
      };

      let updated: Trip = {
        ...trip,
        gpsSharingActive: Boolean(active),
        lastGpsUpdated: active ? 'Just now' : 'GPS paused by driver',
        gpsUpdatedAt: Date.now(),
      };

      if (active && coords && isValidCoordinates(coords.lat, coords.lng)) {
        updated = applyDriverGpsUpdate(updated, {
          lat: coords.lat,
          lng: coords.lng,
          accuracyMeters,
          speedKmh,
          heading,
        });
      }

      store.trips[idx] = updated;
      saveServerStore(store);
      broadcast({ type: 'trip:updated', trip: updated });
      res.json({ trip: updated });
    }
  );

  app.post('/api/driver/trips/:tripId/gps', requireDriver, (req: AuthedRequest, res) => {
    const idx = store.trips.findIndex((t) => t.id === req.params.tripId);
    if (idx === -1) {
      res.status(404).json({ error: 'Trip not found.' });
      return;
    }
    const trip = store.trips[idx];
    if (trip.driverId !== req.auth?.sub) {
      res.status(403).json({ error: 'Not assigned to this trip.' });
      return;
    }
    if (trip.status === 'Completed' || trip.status === 'Cancelled') {
      res.status(400).json({ error: 'Cannot update GPS on an ended trip.' });
      return;
    }

    const { lat, lng, accuracyMeters, speedKmh, heading } = req.body as {
      lat?: number;
      lng?: number;
      accuracyMeters?: number;
      speedKmh?: number;
      heading?: number | null;
    };

    if (!isValidCoordinates(lat, lng)) {
      res.status(400).json({ error: 'Valid lat/lng coordinates are required.' });
      return;
    }

    const updated = applyDriverGpsUpdate(trip, {
      lat: lat as number,
      lng: lng as number,
      accuracyMeters,
      speedKmh,
      heading,
    });
    store.trips[idx] = updated;
    const emitted = evaluateTripNotifications(
      updated,
      store,
      emitPassengerNotification,
      { triggerReason: 'gps_update' }
    );
    if (emitted.length > 0) {
      saveServerStore(store);
    } else {
      scheduleSave();
    }
    broadcast({ type: 'trip:updated', trip: updated });
    res.json({ trip: updated });
  });

  app.post(
    '/api/driver/trips/:tripId/advance-stop',
    requireDriver,
    (req: AuthedRequest, res) => {
      const idx = store.trips.findIndex((t) => t.id === req.params.tripId);
      if (idx === -1) {
        res.status(404).json({ error: 'Trip not found.' });
        return;
      }
      const trip = store.trips[idx];
      if (trip.driverId !== req.auth?.sub) {
        res.status(403).json({ error: 'Not assigned to this trip.' });
        return;
      }

      const route = store.routes.find((r) => r.id === trip.routeId);
      const maxIdx = route ? route.stopSequence.length - 1 : 0;
      const nextIdx = Math.min(maxIdx, trip.currentStopIndex + 1);
      const stopId = route?.stopSequence[nextIdx]?.stopId;
      const stopObj = stopId ? store.stops.find((s) => s.id === stopId) : undefined;
      const reached = Array.isArray(trip.reachedStopIndices)
        ? [...trip.reachedStopIndices]
        : [trip.currentStopIndex];
      if (!reached.includes(nextIdx)) reached.push(nextIdx);

      const updated: Trip = {
        ...trip,
        currentStopIndex: nextIdx,
        progressToNextStop: nextIdx >= maxIdx ? 1 : 0.05,
        reachedStopIndices: reached.sort((a, b) => a - b),
        pendingStopCandidate: undefined,
        gpsSource: trip.gpsSource === 'device_gps' ? 'device_gps' : 'manual_stop',
        coords:
          trip.gpsSource === 'device_gps'
            ? trip.coords
            : stopObj
              ? { lat: stopObj.lat, lng: stopObj.lng }
              : trip.coords,
        gpsUpdatedAt: Date.now(),
        lastGpsUpdated: 'Just now',
      };

      store.trips[idx] = updated;
      evaluateTripNotifications(updated, store, emitPassengerNotification, {
        triggerReason: 'stop_advance',
      });
      saveServerStore(store);
      broadcast({ type: 'trip:updated', trip: updated });
      res.json({ trip: updated });
    }
  );

  app.post('/api/driver/trips/:tripId/delay', requireDriver, (req: AuthedRequest, res) => {
    const idx = store.trips.findIndex((t) => t.id === req.params.tripId);
    if (idx === -1) {
      res.status(404).json({ error: 'Trip not found.' });
      return;
    }
    const trip = store.trips[idx];
    if (trip.driverId !== req.auth?.sub) {
      res.status(403).json({ error: 'Not assigned to this trip.' });
      return;
    }

    const { delayMinutes, note } = req.body as {
      delayMinutes?: number;
      note?: string;
    };
    const mins =
      typeof delayMinutes === 'number' && Number.isFinite(delayMinutes)
        ? Math.max(1, Math.min(180, Math.round(delayMinutes)))
        : 10;

    const bus = store.buses.find((b) => b.id === trip.busId);
    const route = store.routes.find((r) => r.id === trip.routeId);
    const nowLabel = new Date().toLocaleTimeString('en-US', {
      hour: '2-digit',
      minute: '2-digit',
    });
    const newAlert: ServiceAlert = {
      id: `alt-${Date.now()}`,
      title: `${mins} min delay on ${route?.code ?? 'Route'} (${bus?.busNumber ?? 'Bus'})`,
      message:
        typeof note === 'string' && note.trim()
          ? note.trim().slice(0, 300)
          : `Driver reported traffic delay of ${mins} minutes.`,
      severity: 'delay',
      routeId: route?.id,
      busNumber: bus?.busNumber,
      createdAt: nowLabel,
      active: true,
    };

    const updated: Trip = {
      ...trip,
      status: 'Delayed',
      delayMinutes: mins,
      gpsUpdatedAt: Date.now(),
      lastGpsUpdated: 'Just now',
    };

    store.trips[idx] = updated;
    store.alerts.unshift(newAlert);
    evaluateTripNotifications(updated, store, emitPassengerNotification, {
      triggerReason: 'delay_reported',
    });
    saveServerStore(store);
    broadcastFullSync();
    res.json({ trip: updated, alert: newAlert });
  });

  // Admin Authenticated Routes
  app.get('/api/admin/bootstrap', requireAdmin, (_req, res) => {
    res.json({
      drivers: store.drivers.map(sanitizeDriverForAdminOrSelf),
      adminProfile: store.adminProfile,
    });
  });

  app.patch('/api/admin/profile', requireAdmin, (req, res) => {
    const { name, role } = req.body as { name?: string; role?: string };
    if (typeof name === 'string' && name.trim()) {
      store.adminProfile.name = name.trim().slice(0, 80);
    }
    if (typeof role === 'string' && role.trim()) {
      store.adminProfile.role = role.trim().slice(0, 120);
    }
    saveServerStore(store);
    res.json({ adminProfile: store.adminProfile });
  });

  app.post('/api/admin/buses', requireAdmin, (req, res) => {
    const body = req.body as Omit<Bus, 'id'>;
    const bus: Bus = { ...body, id: `bus-${Date.now()}` };
    store.buses.push(bus);
    saveServerStore(store);
    broadcastFullSync();
    res.json({ bus });
  });

  app.put('/api/admin/buses/:id', requireAdmin, (req, res) => {
    const body = req.body as Bus;
    store.buses = store.buses.map((b) =>
      b.id === req.params.id ? { ...body, id: req.params.id } : b
    );
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.delete('/api/admin/buses/:id', requireAdmin, (req, res) => {
    store.buses = store.buses.filter((b) => b.id !== req.params.id);
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.post('/api/admin/drivers', requireAdmin, (req, res) => {
    const body = req.body as Omit<Driver, 'id'>;
    const { password, ...rest } = body;
    const newDrv = {
      ...rest,
      id: `drv-${Date.now()}`,
      passwordHash:
        typeof password === 'string' && password.length >= 6
          ? hashPassword(password)
          : null,
    };
    store.drivers.push(newDrv);
    saveServerStore(store);
    broadcastFullSync();
    res.json({ driver: sanitizeDriverForAdminOrSelf(newDrv) });
  });

  app.put('/api/admin/drivers/:id', requireAdmin, (req, res) => {
    const body = req.body as Driver;
    const { password, ...rest } = body;
    store.drivers = store.drivers.map((d) => {
      if (d.id !== req.params.id) return d;
      return {
        ...d,
        ...rest,
        id: req.params.id,
        passwordHash:
          typeof password === 'string' && password.length >= 6
            ? hashPassword(password)
            : d.passwordHash,
      };
    });
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.delete('/api/admin/drivers/:id', requireAdmin, (req, res) => {
    store.drivers = store.drivers.filter((d) => d.id !== req.params.id);
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.post('/api/admin/stops', requireAdmin, (req, res) => {
    const body = req.body as Omit<Stop, 'id'>;
    const stop: Stop = { ...body, id: `stop-${Date.now()}` };
    store.stops.push(stop);
    saveServerStore(store);
    broadcastFullSync();
    res.json({ stop });
  });

  app.put('/api/admin/stops/:id', requireAdmin, (req, res) => {
    const body = req.body as Stop;
    store.stops = store.stops.map((s) =>
      s.id === req.params.id ? { ...body, id: req.params.id } : s
    );
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.delete('/api/admin/stops/:id', requireAdmin, (req, res) => {
    store.stops = store.stops.filter((s) => s.id !== req.params.id);
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.post('/api/admin/routes', requireAdmin, (req, res) => {
    const body = req.body as Omit<BusRoute, 'id'>;
    const route: BusRoute = { ...body, id: `route-${Date.now()}` };
    store.routes.push(route);
    saveServerStore(store);
    broadcastFullSync();
    res.json({ route });
  });

  app.put('/api/admin/routes/:id', requireAdmin, (req, res) => {
    const body = req.body as BusRoute;
    store.routes = store.routes.map((r) =>
      r.id === req.params.id ? { ...body, id: req.params.id } : r
    );
    for (const sch of store.schedules) {
      if (sch.routeId === req.params.id) {
        evaluateScheduleChangeNotifications(sch.id, store, emitPassengerNotification);
      }
    }
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.delete('/api/admin/routes/:id', requireAdmin, (req, res) => {
    store.routes = store.routes.filter((r) => r.id !== req.params.id);
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.post('/api/admin/schedules', requireAdmin, (req, res) => {
    const body = req.body as Omit<Schedule, 'id'>;
    const schId = `sch-${Date.now()}`;
    const newSchedule: Schedule = { ...body, id: schId };
    const newTrip: Trip = {
      id: `trip-${Date.now()}`,
      scheduleId: schId,
      routeId: body.routeId,
      busId: body.busId,
      driverId: body.driverId,
      date: getTodayDateString(),
      status: 'Scheduled',
      currentStopIndex: 0,
      progressToNextStop: 0,
      delayMinutes: 0,
      gpsSharingActive: false,
      gpsSource: 'dispatch',
      lastGpsUpdated:
        body.trackingMode === 'live_gps' ? 'Awaiting departure' : 'Timetable Only',
    };
    store.schedules.push(newSchedule);
    store.trips.push(newTrip);
    saveServerStore(store);
    broadcastFullSync();
    res.json({ schedule: newSchedule, trip: newTrip });
  });

  app.put('/api/admin/schedules/:id', requireAdmin, (req, res) => {
    const body = req.body as Schedule;
    store.schedules = store.schedules.map((s) =>
      s.id === req.params.id ? { ...body, id: req.params.id } : s
    );
    evaluateScheduleChangeNotifications(
      req.params.id,
      store,
      emitPassengerNotification
    );
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.delete('/api/admin/schedules/:id', requireAdmin, (req, res) => {
    store.schedules = store.schedules.filter((s) => s.id !== req.params.id);
    store.trips = store.trips.filter((t) => t.scheduleId !== req.params.id);
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.patch('/api/admin/trips/:tripId/status', requireAdmin, (req, res) => {
    const { status, delayMinutes } = req.body as {
      status?: TripStatus;
      delayMinutes?: number;
    };
    if (!status) {
      res.status(400).json({ error: 'Trip status is required.' });
      return;
    }
    let updatedTrip: Trip | undefined;
    store.trips = store.trips.map((t) => {
      if (t.id !== req.params.tripId) return t;
      updatedTrip = {
        ...t,
        status,
        delayMinutes:
          typeof delayMinutes === 'number' ? delayMinutes : t.delayMinutes,
        gpsSharingActive:
          status === 'Completed' || status === 'Cancelled'
            ? false
            : t.gpsSharingActive,
      };
      return updatedTrip;
    });
    if (updatedTrip) {
      evaluateTripNotifications(updatedTrip, store, emitPassengerNotification, {
        triggerReason: 'status_changed',
      });
    }
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.get('/api/admin/notifications', requireAdmin, (_req, res) => {
    res.json({
      notifications: store.passengerNotifications,
      activeSubscriptionCount: store.passengerSubscriptions.filter((s) => s.active).length,
      settings: store.notificationSettings,
    });
  });

  app.get('/api/admin/notification-settings', requireAdmin, (_req, res) => {
    res.json({ settings: store.notificationSettings });
  });

  app.put('/api/admin/notification-settings', requireAdmin, (req, res) => {
    const body = req.body as Partial<NotificationSettings>;
    const current = store.notificationSettings;
    store.notificationSettings = {
      geofenceRadiusMeters:
        typeof body.geofenceRadiusMeters === 'number' &&
        Number.isFinite(body.geofenceRadiusMeters)
          ? Math.max(50, Math.min(2000, Math.round(body.geofenceRadiusMeters)))
          : current.geofenceRadiusMeters,
      minSamplesForConfirm:
        typeof body.minSamplesForConfirm === 'number' &&
        Number.isFinite(body.minSamplesForConfirm)
          ? Math.max(1, Math.min(5, Math.round(body.minSamplesForConfirm)))
          : current.minSamplesForConfirm,
      defaultLeadMinutes:
        typeof body.defaultLeadMinutes === 'number' &&
        Number.isFinite(body.defaultLeadMinutes)
          ? Math.max(1, Math.min(30, Math.round(body.defaultLeadMinutes)))
          : current.defaultLeadMinutes,
      staleGpsSeconds:
        typeof body.staleGpsSeconds === 'number' &&
        Number.isFinite(body.staleGpsSeconds)
          ? Math.max(30, Math.min(600, Math.round(body.staleGpsSeconds)))
          : current.staleGpsSeconds,
      autoAlertsEnabled:
        typeof body.autoAlertsEnabled === 'boolean'
          ? body.autoAlertsEnabled
          : current.autoAlertsEnabled,
      nextBusLookaheadMinutes:
        typeof body.nextBusLookaheadMinutes === 'number' &&
        Number.isFinite(body.nextBusLookaheadMinutes)
          ? Math.max(30, Math.min(720, Math.round(body.nextBusLookaheadMinutes)))
          : current.nextBusLookaheadMinutes,
    };
    saveServerStore(store);
    broadcastFullSync();
    res.json({ settings: store.notificationSettings });
  });

  app.post('/api/admin/alerts', requireAdmin, (req, res) => {
    const body = req.body as Omit<ServiceAlert, 'id' | 'createdAt'>;
    const nowLabel = new Date().toLocaleTimeString('en-US', {
      hour: '2-digit',
      minute: '2-digit',
    });
    const alert: ServiceAlert = {
      ...body,
      id: `alt-${Date.now()}`,
      createdAt: nowLabel,
    };
    store.alerts.unshift(alert);
    saveServerStore(store);
    broadcastFullSync();
    res.json({ alert });
  });

  app.patch('/api/admin/alerts/:id/toggle', requireAdmin, (req, res) => {
    store.alerts = store.alerts.map((a) =>
      a.id === req.params.id ? { ...a, active: !a.active } : a
    );
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.delete('/api/admin/alerts/:id', requireAdmin, (req, res) => {
    store.alerts = store.alerts.filter((a) => a.id !== req.params.id);
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.post('/api/admin/reset', requireAdmin, (_req, res) => {
    const fresh = createEmptyState(store.adminPasswordHash, true);
    store.stops = fresh.stops;
    store.routes = fresh.routes;
    store.buses = fresh.buses;
    store.drivers = fresh.drivers;
    store.schedules = fresh.schedules;
    store.trips = fresh.trips;
    store.alerts = fresh.alerts;
    store.passengerSubscriptions = [];
    store.passengerNotifications = [];
    store.notificationSettings = { ...DEFAULT_NOTIFICATION_SETTINGS };
    store.adminProfile = fresh.adminProfile;
    store.explicitlyCleared = true;
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  app.post('/api/admin/seed-trichy', requireAdmin, (_req, res) => {
    const seeded = createTrichySeedState(store.adminPasswordHash);
    store.stops = seeded.stops;
    store.routes = seeded.routes;
    store.buses = seeded.buses;
    store.drivers = seeded.drivers;
    store.schedules = seeded.schedules;
    store.trips = seeded.trips;
    store.alerts = seeded.alerts;
    store.passengerSubscriptions = [];
    store.passengerNotifications = [];
    store.notificationSettings = { ...DEFAULT_NOTIFICATION_SETTINGS };
    store.adminProfile = seeded.adminProfile;
    store.demoDriverPhone = seeded.demoDriverPhone;
    store.explicitlyCleared = false;
    saveServerStore(store);
    broadcastFullSync();
    res.json({ ok: true });
  });

  // Vite dev middleware or static production serving
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found.');
      }
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`SMART TRACK server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
