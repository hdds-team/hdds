#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright (c) 2025-2026 naskel.com
#
# rclpy counterpart of message_content_subscriber: compares every field of the
# messages from message_content_publisher with the fixed instances below, which
# mirror hdds_probe/fixtures.hpp value for value. Output format is the same:
#   CONTENT <type> OK
#   CONTENT <type> MISMATCH <field path>

import sys

import rclpy
from rclpy.node import Node

from builtin_interfaces.msg import Time
from diagnostic_msgs.msg import DiagnosticArray, DiagnosticStatus, KeyValue
from rcl_interfaces.msg import ParameterValue
from sensor_msgs.msg import JointState
from std_msgs.msg import Header

STAMP_SEC = 1700000000
STAMP_NANOSEC = 123456789

JOINT_STATE_TOPIC = '/gate_content/joint_state'
DIAGNOSTICS_TOPIC = '/gate_content/diagnostics'
PARAMETER_VALUE_TOPIC = '/gate_content/parameter_value'


def joint_state_fixture():
    return JointState(
        header=Header(stamp=Time(sec=STAMP_SEC, nanosec=STAMP_NANOSEC),
                      frame_id='base_link'),
        name=['shoulder_pan', 'elbow', 'wrist_roll'],
        position=[0.5, -1.25, 0.003],
        velocity=[0.0, 1.0e10, -2.5],
        effort=[])


def diagnostic_array_fixture():
    return DiagnosticArray(
        header=Header(stamp=Time(sec=STAMP_SEC + 1, nanosec=42), frame_id=''),
        status=[
            DiagnosticStatus(
                level=b'\x00', name='motor_driver', message='nominal',
                hardware_id='hw-0042',
                values=[KeyValue(key='temperature', value='41.5'),
                        KeyValue(key='voltage', value='24.1')]),
            DiagnosticStatus(
                level=b'\x02', name='encoder', message='CRC mismatch',
                hardware_id='',
                values=[KeyValue(key='error_code', value='0x1f')]),
        ])


def parameter_value_fixture():
    return ParameterValue(
        type=7,
        bool_value=True,
        integer_value=-9000000000,
        double_value=2.5,
        string_value='scalar text',
        byte_array_value=[b'\x00', b'\x7f', b'\xff'],
        bool_array_value=[True, False, True],
        integer_array_value=[0, -1, 1234567890123],
        double_array_value=[0.0, -0.5, 3.141592653589793],
        string_array_value=['', 'alpha', 'with space'])


def _join(path, name):
    return f'{path}.{name}' if path else name


def _items(value):
    # rclpy hands byte data back as bytes when it was built locally, and as a
    # list of one-byte bytes objects after deserialization: compare as ints.
    if isinstance(value, (bytes, bytearray)):
        return list(value)
    return [int.from_bytes(v, 'big') if isinstance(v, bytes) else v for v in value]


def diff(got, want, path=''):
    """Return '' when equal, else the path of the first differing field."""
    if hasattr(want, 'get_fields_and_field_types'):
        for name in want.get_fields_and_field_types():
            found = diff(getattr(got, name), getattr(want, name), _join(path, name))
            if found:
                return found
        return ''
    if isinstance(want, (bool, int, float, str)):
        return '' if got == want else path
    got_items, want_items = _items(got), _items(want)
    if len(got_items) != len(want_items):
        return f'{path} (length)'
    for i, (g, w) in enumerate(zip(got_items, want_items)):
        found = diff(g, w, f'{path}[{i}]')
        if found:
            return found
    return ''


class Verdict:
    def __init__(self, type_name):
        self.type_name = type_name
        self.reported_ok = False

    def record(self, found):
        if found:
            print(f'CONTENT {self.type_name} MISMATCH {found}', flush=True)
        elif not self.reported_ok:
            print(f'CONTENT {self.type_name} OK', flush=True)
            self.reported_ok = True


def main(argv):
    rclpy.init(args=argv)
    node = Node('rclpy_content_subscriber')

    joint = Verdict('JointState')
    diag = Verdict('DiagnosticArray')
    param = Verdict('ParameterValue')

    node.create_subscription(
        JointState, JOINT_STATE_TOPIC,
        lambda msg: joint.record(diff(msg, joint_state_fixture())), 10)
    node.create_subscription(
        DiagnosticArray, DIAGNOSTICS_TOPIC,
        lambda msg: diag.record(diff(msg, diagnostic_array_fixture())), 10)
    node.create_subscription(
        ParameterValue, PARAMETER_VALUE_TOPIC,
        lambda msg: param.record(diff(msg, parameter_value_fixture())), 10)

    try:
        rclpy.spin(node)
    finally:
        node.destroy_node()
        rclpy.shutdown()
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
