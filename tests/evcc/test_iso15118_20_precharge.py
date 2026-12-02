"""Regression coverage for completing DC precharge before PowerDelivery."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, sentinel

import pytest

from iso15118.evcc.states.iso15118_20_states import DCPreCharge, PowerDelivery
from iso15118.shared.messages.iso15118_20.common_types import (
    MessageHeader,
    Processing,
    RationalNumber,
    ResponseCode,
)
from iso15118.shared.messages.iso15118_20.dc import DCPreChargeReq, DCPreChargeRes


@pytest.mark.asyncio
@pytest.mark.parametrize("waiting_voltages", [[], [0], [0, 0]])
async def test_precharge_sends_finished_before_power_delivery(waiting_voltages):
    target = RationalNumber(exponent=0, value=200)
    controller = SimpleNamespace(
        is_precharged=AsyncMock(
            side_effect=lambda voltage: voltage.get_decimal_value() == 200
        ),
        get_present_voltage=AsyncMock(return_value=target),
        get_target_voltage=AsyncMock(return_value=target),
    )
    session = SimpleNamespace(session_id="9FED2020187972DB", ev_controller=controller)
    state = DCPreCharge(session)
    state.check_msg_v20 = Mock(side_effect=lambda message, expected: message)
    state.create_next_message = Mock()
    state.build_power_delivery_req = AsyncMock(return_value=sentinel.power_delivery)

    # The first precharge request was sent by DCCableCheck with Ongoing.
    for voltage in [*waiting_voltages, 200]:
        response = DCPreChargeRes(
            header=MessageHeader(session_id=session.session_id, timestamp=0),
            response_code=ResponseCode.OK,
            evse_present_voltage=RationalNumber(exponent=0, value=voltage),
        )
        await state.process_message(response)
        next_state, request = state.create_next_message.call_args.args[:2]
        assert next_state is None
        assert isinstance(request, DCPreChargeReq)
        assert request.ev_processing == (
            Processing.FINISHED if voltage == 200 else Processing.ONGOING
        )
        state.build_power_delivery_req.assert_not_awaited()

    # Only the response to the Finished request permits PowerDelivery.
    await state.process_message(response)
    next_state, request = state.create_next_message.call_args.args[:2]
    assert next_state is PowerDelivery
    assert request is sentinel.power_delivery
    state.build_power_delivery_req.assert_awaited_once()
