// src/cf-graphql.ts
import { CFLogEvent, Env } from './types';

interface GraphQLResponse<T> {
  data?: T;
  errors?: Array<{ message: string }>;
}

interface ZoneData {
  viewer: {
    zones: Array<{
      httpRequestsAdaptiveGroups: AdaptiveGroup[];
      firewallEventsAdaptiveGroups: FirewallGroup[];
    }>;
  };
}

interface AdaptiveGroup {
  count: number;
  dimensions: {
    clientIP: string;
    clientRequestPath: string;
    clientRequestHTTPMethodName: string;
    edgeResponseStatus: number;
    clientASN: number;
    clientCountryName: string;
  };
  quantiles?: {
    edgeTimeToFirstByteMsP50: number;
    edgeTimeToFirstByteMsP90: number;
    edgeTimeToFirstByteMsP95: number;
    edgeTimeToFirstByteMsP99: number;
    edgeResponseBytesP50: number;
    edgeResponseBytesP90: number;
    edgeResponseBytesP95: number;
    edgeResponseBytesP99: number;
    originResponseDurationMsP50: number;
    originResponseDurationMsP90: number;
    originResponseDurationMsP95: number;
    originResponseDurationMsP99: number;
    edgeDnsResponseTimeMsP50: number;
    edgeDnsResponseTimeMsP90: number;
    edgeDnsResponseTimeMsP95: number;
    edgeDnsResponseTimeMsP99: number;
  };
}

interface FirewallGroup {
  count: number;
  dimensions: {
    clientIP: string;
    clientRequestPath: string;
    action: string;
    source: string;
    ruleId: string;
    edgeResponseStatus: number;
  };
}

const HTTP_QUERY = `
query($zoneTag: String!, $filter: HttpRequestsAdaptiveGroupsFilter_InputObject!, $limit: Int!) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      httpRequestsAdaptiveGroups(limit: $limit, filter: $filter, orderBy: [count_DESC]) {
        count
        dimensions {
          clientIP
          clientRequestPath
          clientRequestHTTPMethodName
          edgeResponseStatus
          clientASN
          clientCountryName
        }
        quantiles {
          edgeTimeToFirstByteMsP50
          edgeTimeToFirstByteMsP90
          edgeTimeToFirstByteMsP95
          edgeTimeToFirstByteMsP99
          edgeResponseBytesP50
          edgeResponseBytesP90
          edgeResponseBytesP95
          edgeResponseBytesP99
          originResponseDurationMsP50
          originResponseDurationMsP90
          originResponseDurationMsP95
          originResponseDurationMsP99
          edgeDnsResponseTimeMsP50
          edgeDnsResponseTimeMsP90
          edgeDnsResponseTimeMsP95
          edgeDnsResponseTimeMsP99
        }
      }
    }
  }
}
`;

const WAF_QUERY = `
query($zoneTag: String!, $filter: FirewallEventsAdaptiveFilter_InputObject!, $limit: Int!) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptiveGroups(limit: $limit, filter: $filter, orderBy: [count_DESC]) {
        count
        dimensions {
          clientIP
          clientRequestPath
          action
          source
          ruleId
          edgeResponseStatus
        }
      }
    }
  }
}
`;

const AUTH_QUERY = `
query($zoneTag: String!, $filter: HttpRequestsAdaptiveGroupsFilter_InputObject!, $limit: Int!) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      httpRequestsAdaptiveGroups(limit: $limit, filter: $filter, orderBy: [count_DESC]) {
        count
        dimensions {
          clientIP
          clientRequestPath
          edgeResponseStatus
          clientASN
          clientCountryName
        }
      }
    }
  }
}
`;

export async function queryCloudflareGraphQL(env: Env, zoneTag: string, windowStart: number, windowEnd: number): Promise<CFLogEvent[]> {
  const startISO = new Date(windowStart).toISOString();
  const endISO = new Date(windowEnd).toISOString();
  const limit = 5000;

  const authHeaders = {
    'Authorization': `Bearer ${env.CF_API_TOKEN}`,
    'Content-Type': 'application/json',
  };

  // 1. HTTP requests with quantiles
  const httpFilter = { datetime_geq: startISO, datetime_lt: endISO };
  const httpResp = await fetchGraphQL<ZoneData>(env.CF_GRAPHQL_ENDPOINT, HTTP_QUERY, { zoneTag, filter: httpFilter, limit }, authHeaders);

  // 2. Firewall events
  const wafFilter = { datetime_geq: startISO, datetime_lt: endISO, source_notin: ['ratelimit'] };
  const wafResp = await fetchGraphQL<ZoneData>(env.CF_GRAPHQL_ENDPOINT, WAF_QUERY, { zoneTag, filter: wafFilter, limit }, authHeaders);

  // 3. Auth endpoints
  const authPaths = ['/login', '/admin', '/wp-login.php', '/api/login', '/signin', '/auth'];
  const authFilter = { datetime_geq: startISO, datetime_lt: endISO, clientRequestPath_in: authPaths };
  const authResp = await fetchGraphQL<ZoneData>(env.CF_GRAPHQL_ENDPOINT, AUTH_QUERY, { zoneTag, filter: authFilter, limit }, authHeaders);

  const events: CFLogEvent[] = [];

  // HTTP adaptive groups
  for (const zone of httpResp.data?.viewer.zones || []) {
    for (const group of zone.httpRequestsAdaptiveGroups || []) {
      const dim = group.dimensions;
      const q = group.quantiles;
      events.push({
        clientIP: dim.clientIP,
        clientRequestPath: dim.clientRequestPath,
        clientRequestHTTPMethodName: dim.clientRequestHTTPMethodName,
        edgeResponseStatus: dim.edgeResponseStatus,
        edgeResponseBytes: q?.edgeResponseBytesP99,
        edgeTimeToFirstByteMs: q?.edgeTimeToFirstByteMsP99,
        originResponseDurationMs: q?.originResponseDurationMsP99,
        edgeDnsResponseTimeMs: q?.edgeDnsResponseTimeMsP99,
        clientASN: dim.clientASN,
        clientCountry: dim.clientCountryName,
        count: group.count,
        edgeTimeToFirstByteMsP50: q?.edgeTimeToFirstByteMsP50,
        edgeTimeToFirstByteMsP90: q?.edgeTimeToFirstByteMsP90,
        edgeTimeToFirstByteMsP95: q?.edgeTimeToFirstByteMsP95,
        edgeTimeToFirstByteMsP99: q?.edgeTimeToFirstByteMsP99,
        edgeResponseBytesP50: q?.edgeResponseBytesP50,
        edgeResponseBytesP90: q?.edgeResponseBytesP90,
        edgeResponseBytesP95: q?.edgeResponseBytesP95,
        edgeResponseBytesP99: q?.edgeResponseBytesP99,
        originResponseDurationMsP50: q?.originResponseDurationMsP50,
        originResponseDurationMsP90: q?.originResponseDurationMsP90,
        originResponseDurationMsP95: q?.originResponseDurationMsP95,
        originResponseDurationMsP99: q?.originResponseDurationMsP99,
        edgeDnsResponseTimeMsP50: q?.edgeDnsResponseTimeMsP50,
        edgeDnsResponseTimeMsP90: q?.edgeDnsResponseTimeMsP90,
        edgeDnsResponseTimeMsP95: q?.edgeDnsResponseTimeMsP95,
        edgeDnsResponseTimeMsP99: q?.edgeDnsResponseTimeMsP99,
        zone_id: zoneTag,
        window_start: windowStart,
        window_end: windowEnd,
      });
    }
  }

  // Firewall events
  for (const zone of wafResp.data?.viewer.zones || []) {
    for (const group of zone.firewallEventsAdaptiveGroups || []) {
      const dim = group.dimensions;
      const existing = events.find(e => e.clientIP === dim.clientIP && e.clientRequestPath === dim.clientRequestPath);
      if (existing) {
        existing.wafAction = dim.action;
        existing.wafRuleID = dim.ruleId;
        existing.wafRuleMessage = dim.source;
        existing.edgeResponseStatus = dim.edgeResponseStatus;
      } else {
        events.push({
          clientIP: dim.clientIP,
          clientRequestPath: dim.clientRequestPath,
          wafAction: dim.action,
          wafRuleID: dim.ruleId,
          wafRuleMessage: dim.source,
          edgeResponseStatus: dim.edgeResponseStatus,
          zone_id: zoneTag,
          window_start: windowStart,
          window_end: windowEnd,
        });
      }
    }
  }

  // Auth events
  for (const zone of authResp.data?.viewer.zones || []) {
    for (const group of zone.httpRequestsAdaptiveGroups || []) {
      const dim = group.dimensions;
      const existing = events.find(e => e.clientIP === dim.clientIP && e.clientRequestPath === dim.clientRequestPath);
      if (existing) {
        existing.edgeResponseStatus = dim.edgeResponseStatus;
      } else {
        events.push({
          clientIP: dim.clientIP,
          clientRequestPath: dim.clientRequestPath,
          edgeResponseStatus: dim.edgeResponseStatus,
          clientASN: dim.clientASN,
          clientCountry: dim.clientCountryName,
          zone_id: zoneTag,
          window_start: windowStart,
          window_end: windowEnd,
        });
      }
    }
  }

  return events;
}

async function fetchGraphQL<T>(endpoint: string, query: string, variables: any, headers: Record<string, string>): Promise<GraphQLResponse<T>> {
  const res = await fetch(endpoint, {
    method: 'POST',
    headers,
    body: JSON.stringify({ query, variables }),
  });
  return res.json() as Promise<GraphQLResponse<T>>;
}
